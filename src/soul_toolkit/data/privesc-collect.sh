#!/bin/sh
# soul-toolkit privesc collector. POSIX sh, read-only: it reads the system and
# prints facts in a sectioned format the analyzer parses. It changes nothing on
# the target, runs no exploits, and writes no files. Safe to read before running.
#
# Output format: lines between "##BEGIN <name>" and "##END <name>" belong to
# section <name>. The analyzer never trusts the target to score anything; it
# only reads these facts.

SOUL_PRIVESC_VERSION=1
# Keep output stable and parseable regardless of the target's locale.
LC_ALL=C
export LC_ALL

emit_begin() { printf '##BEGIN %s\n' "$1"; }
emit_end() { printf '##END %s\n' "$1"; }

# A curated list of files whose writability or readability decides a privesc
# route. The analyzer reads the W/R/- marker; it never re-tests on its own.
CRITICAL_FILES="/etc/passwd /etc/shadow /etc/sudoers /etc/crontab /etc/group /etc/ld.so.conf"
CRITICAL_DIRS="/etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/sudoers.d /etc/systemd/system /etc/ld.so.conf.d"

mark_path() {
    # "W path" writable, "R path" readable-not-writable, "- path" neither, "x path" absent.
    if [ ! -e "$1" ]; then printf 'x %s\n' "$1"; return; fi
    if [ -w "$1" ]; then printf 'W %s\n' "$1"
    elif [ -r "$1" ]; then printf 'R %s\n' "$1"
    else printf -- '- %s\n' "$1"; fi
}

mark_job() {
    # Like mark_path, for something cron runs. Directories and devices (/, /dev/null) aren't
    # jobs. "N path" = the script doesn't exist but we could create it.
    if [ -f "$1" ]; then mark_path "$1"
    elif [ ! -e "$1" ] && [ -w "$(dirname "$1")" ]; then printf 'N %s\n' "$1"; fi
}

printf '##SOUL-PRIVESC v%s\n' "$SOUL_PRIVESC_VERSION"

# ---- meta ---------------------------------------------------------------
emit_begin meta
printf 'user=%s\n' "$(id -un 2>/dev/null || whoami 2>/dev/null)"
printf 'id=%s\n' "$(id 2>/dev/null)"
printf 'hostname=%s\n' "$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null)"
printf 'uname=%s\n' "$(uname -a 2>/dev/null)"
printf 'kernel=%s\n' "$(uname -r 2>/dev/null)"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release 2>/dev/null
    printf 'os=%s\n' "$PRETTY_NAME"
elif [ -r /etc/debian_version ]; then   # before 2012 or so there was no os-release
    printf 'os=Debian %s\n' "$(cat /etc/debian_version)"
elif [ -r /etc/redhat-release ]; then
    printf 'os=%s\n' "$(cat /etc/redhat-release)"
fi
printf 'path=%s\n' "$PATH"
printf 'shell=%s\n' "$SHELL"
# From here on, also look where ordinary users' PATH often doesn't: getcap lives in /sbin on Debian.
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
if command -v pkexec >/dev/null 2>&1; then
    printf 'pkexec_version=%s\n' "$(pkexec --version 2>/dev/null | head -n1)"
fi
sudo_v=$(sudo -V 2>/dev/null | head -n1)
[ -n "$sudo_v" ] && printf 'sudo_version=%s\n' "$sudo_v"
emit_end meta

# ---- sudo rights (no password prompt, never triggers one) ---------------
emit_begin sudo
# -n never prompts; if a password is required it just fails, changing nothing. sudo 1.7 rejects
# -n together with -l, so there we use -S, which reads the (empty) password from stdin instead.
if command -v sudo >/dev/null 2>&1; then
    if rules=$(sudo -n -l 2>&1 </dev/null); then
        printf '%s\n' "$rules"
    else
        case $rules in
            *"may not run sudo"*) ;;
            *usage:*) sudo -S -l 2>/dev/null </dev/null || printf '##password-required\n' ;;
            *) printf '##password-required\n' ;;
        esac
    fi
fi
emit_end sudo

# ---- SUID / SGID binaries ----------------------------------------------
emit_begin suid
find / -path /proc -prune -o -perm -4000 -type f -user root -print 2>/dev/null
emit_end suid

# SUID files owned by someone else give you that account, not root: "<owner> <path>".
emit_begin suid_other
find / -path /proc -prune -o -perm -4000 -type f ! -user root -print 2>/dev/null | while read -r p; do
    printf '%s %s\n' "$(ls -ld "$p" 2>/dev/null | awk '{ print $3 }')" "$p"
done
emit_end suid_other

emit_begin sgid
find / -path /proc -prune -o -perm -2000 -type f -print 2>/dev/null
emit_end sgid

# ---- file capabilities --------------------------------------------------
emit_begin caps
if command -v getcap >/dev/null 2>&1; then
    getcap -r / 2>/dev/null
else
    printf '##no-getcap\n'
fi
emit_end caps

# ---- cron ---------------------------------------------------------------
emit_begin cron_crontab
[ -r /etc/crontab ] && cat /etc/crontab 2>/dev/null
emit_end cron_crontab

emit_begin cron_files
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        [ -f "$f" ] && mark_path "$f"
    done
done
emit_end cron_files

# Scripts referenced in /etc/crontab and /etc/cron.d, with their writability.
emit_begin cron_scripts
for src in /etc/crontab /etc/cron.d/*; do
    [ -r "$src" ] || continue
    # Absolute paths in jobs root runs, plus a bare command name (field 7), which cron looks up
    # in the PATH set in that file.
    cron_path=$(sed -n 's/^PATH=//p' "$src" 2>/dev/null | head -n1)
    awk '/^[ \t]*[0-9*@]/ { u = ($1 ~ /^@/) ? 2 : 6
        if ($u != "root") next
        for (i=u+1;i<=NF;i++) if ($i ~ /^\//) print $i
        if ($(u+1) ~ /^[A-Za-z0-9_.-]+$/) print "BARE " $(u+1) }' "$src" 2>/dev/null |
    while read -r a b; do
        if [ "$a" != BARE ]; then mark_job "$a"; continue; fi
        case $b in cd|test|command|root|run-parts|if|exec) continue ;; esac
        old_ifs=$IFS; IFS=:
        for d in ${cron_path:-/usr/bin:/bin}; do
            # The first match runs, unless an earlier PATH folder is writable by us.
            if [ -f "$d/$b" ]; then mark_path "$d/$b"; break; fi
            if [ -d "$d" ] && [ -w "$d" ]; then printf 'N %s\n' "$d/$b"; break; fi
        done
        IFS=$old_ifs
    done
done | sort -u
emit_end cron_scripts

# Root jobs that run tar, rsync, chown... on a bare `*`. If we can write to the folder it runs in,
# file names there become options. "W <folder>|<where>|<line>", or "-" when we can't write to it.
emit_begin cron_wildcards
wildcards() {
    # stdin: shell lines; $1: where they come from. Follows `cd` so we know the folder.
    awk '{ line = $0; sub(/^[ \t]+/, "", line); if (line ~ /^#/) next
        if (match(line, /(^|[ ;&(])cd[ \t]+\/[^ ;&|)]*/)) {
            dir = substr(line, RSTART, RLENGTH); sub(/^.*cd[ \t]+/, "", dir) }
        if (line ~ /(^|[ \/;&|])(tar|rsync|chown|chmod|7z|7za|zip)[ \t]/ && line ~ /[ \t]\*([ \t;&|)]|$)/)
            print (dir == "" ? "?" : dir) "|" line }' 2>/dev/null |
    while IFS='|' read -r dir line; do
        if [ -d "$dir" ] && [ -w "$dir" ]; then m=W; else m=-; fi
        printf '%s %s|%s|%s\n' "$m" "$dir" "$1" "$line"
    done
}
for src in /etc/crontab /etc/cron.d/*; do
    [ -r "$src" ] || continue
    awk '/^[ \t]*[0-9*@]/ { u = ($1 ~ /^@/) ? 2 : 6; if ($u != "root") next
        for (i=1;i<=u;i++) $i=""; print }' "$src" 2>/dev/null | wildcards "$src"
    awk '/^[ \t]*[0-9*@]/ { u = ($1 ~ /^@/) ? 2 : 6; if ($u == "root")
        for (i=u+1;i<=NF;i++) if ($i ~ /^\//) print $i }' "$src" 2>/dev/null
done | while read -r a b; do
    # Lines from wildcards() already have their marker; the rest are script paths to look inside.
    case $a in
        W|-) printf '%s %s\n' "$a" "$b" ;;
        /*) [ -f "$a" ] && [ -r "$a" ] && [ "$(head -c 2 "$a" 2>/dev/null)" = '#!' ] && wildcards "$a" <"$a" ;;
    esac
done | sort -u
emit_end cron_wildcards

# ---- systemd timers -----------------------------------------------------
emit_begin timers
if command -v systemctl >/dev/null 2>&1; then
    systemctl list-timers --all --no-pager 2>/dev/null | head -n 40
else
    printf '##no-systemctl\n'
fi
emit_end timers

# ---- critical files: readability / writability --------------------------
emit_begin critical
for f in $CRITICAL_FILES; do mark_path "$f"; done
for d in $CRITICAL_DIRS; do mark_path "$d"; done
emit_end critical

# ---- world/group-writable service & script files we could hijack --------
emit_begin writable_units
# Writable .service / .timer files run as whatever User= they set (often root).
find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system -type f \
    \( -name '*.service' -o -name '*.timer' \) -writable 2>/dev/null | head -n 40
emit_end writable_units

# ---- NFS exports (no_root_squash is a classic root route) ---------------
emit_begin exports
[ -r /etc/exports ] && cat /etc/exports 2>/dev/null
emit_end exports

# ---- credentials & keys we can read ------------------------------------
emit_begin ssh_keys
# Private keys readable by us, in homes and common spots.
find /home /root /tmp /var /opt -maxdepth 4 -type f \( -name 'id_rsa' -o -name 'id_ecdsa' \
    -o -name 'id_ed25519' -o -name 'id_dsa' \) 2>/dev/null | while read -r k; do
    [ -r "$k" ] && printf 'R %s\n' "$k"
done | head -n 20
emit_end ssh_keys

emit_begin configs
# Config files we can read that mention a password. Scoped to the usual spots so
# this stays fast; the analyzer only reports the paths, never the contents here.
# From /etc only application folders: stock system files mention passwords all the time.
{
    for base in /var/www /home /opt /srv /etc/openvpn /etc/mysql /etc/phpmyadmin /etc/wordpress /etc/tomcat*; do
        [ -d "$base" ] || continue
        grep -rIl -e 'password' -e 'passwd' -e 'DB_PASS' "$base" 2>/dev/null
    done
    # A VPN config can name a file that holds the login. It may not contain the word "password".
    find /home /etc/openvpn /opt -maxdepth 4 \( -name '*.ovpn' -o -name '*.conf' \) -type f 2>/dev/null |
    while read -r v; do awk '$1 == "auth-user-pass" && $2 != "" { print $2 }' "$v" 2>/dev/null; done |
    while read -r a; do [ -f "$a" ] && [ -r "$a" ] && printf '%s\n' "$a"; done
} | grep -Ev '\.(png|jpg|gif|svg|woff2?|ttf|js|css|c|h|cpp|o|md|rst|pyc)$' |
    grep -Eiv '/(linpeas|linenum|lse|linux-exploit-suggester|les|pspy)[^/]*$|history$' | sort -u | head -n 40
emit_end configs

emit_begin history
for h in /home/*/.*history /root/.*history; do
    [ -f "$h" ] && [ -r "$h" ] && [ -s "$h" ] || continue
    printf 'R %s\n' "$h"
done 2>/dev/null | head -n 20
emit_end history

# ---- processes (pspy-lite: a single snapshot of what runs as root) ------
emit_begin procs
ps -eo user,pid,cmd 2>/dev/null | grep -E '^root' | grep -Ev 'ps -eo|\[' | head -n 120
emit_end procs

printf '##SOUL-PRIVESC-END\n'
