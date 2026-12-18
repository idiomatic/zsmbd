#!/bin/sh
# Interoperability tests: real Linux SMB clients against a running zsmbd.
# See README.md in this directory. Run as root on Fedora or Alpine:
#
#     test/interop/run.sh [PATH/TO/zsmbd]
#
# The kernel-client tests are skipped when this host can't mount CIFS;
# INTEROP_REQUIRE_KERNEL=1 makes that a failure instead.

set -u
BIN=${1:-./zig-out/bin/zsmbd}
case $BIN in /*) ;; *) BIN=$PWD/$BIN ;; esac
W=$(mktemp -d)
PORT=4450
PW='correct horse battery staple'
SP=
WP=
npass=0
nfail=0
nskip=0

Z() { "$BIN" --config "$W/zsmbd.conf" "$@"; }

# setup COMMAND...: a step every test after it needs; its output is kept
# out of the way, but a failure stops the run, showing why.
setup() {
    if ! out=$("$@" 2>&1); then
        echo "setup failed: $*"
        echo "$out"
        exit 1
    fi
}

cleanup() {
    umount "$W/mnt" 2>/dev/null
    [ -n "$SP" ] && kill "$SP" 2>/dev/null
    [ -n "$WP" ] && kill "$WP" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT

# t NAME FUNCTION: runs FUNCTION, reports PASS or FAIL with its output tail.
t() {
    name=$1
    shift
    if "$@" >"$W/out.$name" 2>&1; then
        npass=$((npass + 1))
        echo "PASS $name"
    else
        nfail=$((nfail + 1))
        echo "FAIL $name"
        tail -n 6 "$W/out.$name" | sed 's/^/     | /'
    fi
}

# sc SHARE COMMANDS [OPTION]: smbclient signed in as hal, ended after
# $SLOW s.
sc() {
    timeout -k 5 $SLOW smbclient "//127.0.0.1/$1" -p $PORT -U "hal%$PW" -m SMB3_11 \
        --option="${3:-client smb encrypt=default}" -c "$2"
}

# anon SHARE COMMANDS: smbclient with no sign-in, ended after $LIMIT s.
anon() {
    timeout -k 5 $LIMIT smbclient "//127.0.0.1/$1" -p $PORT -N -m SMB3_11 -c "$2"
}

# A test expecting a refusal runs its command under `timeout $LIMIT`, so
# a command that hangs instead fails (status 124) rather than stalling
# the run; other smbclient runs get $SLOW, for transfers. `-k 5` kills
# one that ignores SIGTERM.
LIMIT=30
SLOW=300

# refused COMMAND...: COMMAND failed within $LIMIT s (a timeout, 124,
# isn't a refusal).
refused() {
    timeout -k 5 $LIMIT "$@"
    st=$?
    if [ "$st" -eq 124 ]; then
        echo "$1 timed out after $LIMIT s"
        return 1
    fi
    [ "$st" -ne 0 ]
}

# stop_pid PID: SIGTERM, then PID's exit status, waiting at most $LIMIT s
# before SIGKILL (status 137), so a stop that hangs fails instead.
stop_pid() {
    kill "$1"
    (
        sleep $LIMIT
        kill -9 "$1"
    ) >/dev/null 2>&1 &
    wd=$!
    wait "$1"
    st=$?
    kill "$wd" 2>/dev/null
    [ "$st" -ne 137 ] || echo "still running $LIMIT s after SIGTERM; killed"
    return "$st"
}

start_server() {
    # Not through Z: $! must be zsmbd itself, to be killed and inspected.
    "$BIN" --config "$W/zsmbd.conf" serve \
        --smb "127.0.0.1:$PORT" >"$W/server.log" 2>&1 &
    SP=$!
    n=0
    # Its control socket's own line, not the warning that it has none.
    until grep -qF "zsmbd: control socket $W/zsmbd.conf.sock" "$W/server.log" 2>/dev/null; do
        n=$((n + 1))
        if [ $n -gt 100 ] || ! kill -0 "$SP" 2>/dev/null ||
            grep -q "no control socket" "$W/server.log"; then
            echo "zsmbd did not start:"
            cat "$W/server.log"
            exit 1
        fi
        sleep 0.1
    done
}

# The web console, a process of its own beside serve.
start_web() {
    # Not through Z, as for serve: $! must be zsmbd itself.
    "$BIN" --config "$W/zsmbd.conf" web 127.0.0.1:8445 \
        >"$W/web.log" 2>&1 &
    WP=$!
    n=0
    until grep -q "sign in at" "$W/web.log" 2>/dev/null; do
        n=$((n + 1))
        if [ $n -gt 100 ] || ! kill -0 "$WP" 2>/dev/null; then
            echo "zsmbd web did not start:"
            cat "$W/web.log"
            exit 1
        fi
        sleep 0.1
    done
}

# SIGTERM ends serve with status 0, and serve removes its own control
# socket; run through t, so either failing is a failed test.
serve_stops_cleanly() {
    stop_pid "$SP"
    st=$?
    SP=
    [ "$st" -eq 0 ] || { echo "serve exited with status $st"; return 1; }
    [ ! -e "$W/zsmbd.conf.sock" ] || { echo "serve left its control socket"; return 1; }
}

stop_server() {
    t serve-stops-cleanly serve_stops_cleanly
}

# SIGTERM ends zsmbd web with status 0.
web_stops_cleanly() {
    stop_pid "$WP"
    st=$?
    WP=
    [ "$st" -eq 0 ] || { echo "zsmbd web exited with status $st"; return 1; }
}

# ---------------------------------------------------------------- tests

big_file() {
    cd "$W/local" || return 1
    sc data "put big.bin; get big.bin big.back" && cmp big.bin big.back
}

basic_operations() {
    cd "$W/local" || return 1
    sc data "put tiny.txt; mkdir d; rename tiny.txt t2.txt; ls T2.TXT; del t2.txt; rmdir d" |
        grep -q ' t2.txt ' && [ ! -e "$W/data/d" ] && [ ! -e "$W/data/t2.txt" ]
}

many_small_files() {
    cd "$W/local" || return 1
    sc data "prompt OFF; mput s*.txt" >/dev/null &&
        [ "$(ls "$W/data" | grep -c '^s[0-9]*\.txt$')" -eq 100 ]
}

unicode_and_long_names() {
    cd "$W/local" || return 1
    long=$(printf 'x%.0s' $(seq 1 200))
    echo u >'ünï-日本語-😀.txt'
    echo l >"$long.txt"
    sc data "put ünï-日本語-😀.txt; put $long.txt; mkdir \"dir ünï\"; rename ünï-日本語-😀.txt \"dir ünï\\moved.txt\"" >/dev/null &&
        [ -f "$W/data/dir ünï/moved.txt" ] && [ -f "$W/data/$long.txt" ]
}

wrong_password_refused() {
    out=$(timeout -k 5 $LIMIT smbclient //127.0.0.1/data -p $PORT -U 'hal%wrong' -m SMB3_11 -c ls 2>&1)
    echo "$out"
    echo "$out" | grep -q NT_STATUS_LOGON_FAILURE
}

read_only_share_denies_writes() {
    cd "$W/local" || return 1
    out=$(timeout -k 5 $LIMIT smbclient //127.0.0.1/rodata -p $PORT -U "hal%$PW" -m SMB3_11 -c "put tiny.txt x" 2>&1)
    echo "$out"
    echo "$out" | grep -q NT_STATUS_ACCESS_DENIED && [ ! -e "$W/ro/x" ]
}

guest_warning_logged() {
    grep -q "share pub allows guests, but signing is required" "$W/server.log"
}

guests_refused_while_signing_required() {
    out=$(anon pub "get g.txt $W/local/g.out" 2>&1)
    echo "$out"
    [ ! -e "$W/local/g.out" ]
}

parallel_sessions() { # COUNT [enc]
    n=$1
    if [ "${2:-}" = enc ]; then opt='client smb encrypt=required'; else opt='client smb encrypt=default'; fi
    rm -rf "$W/par"
    mkdir -p "$W/par"
    pids=
    i=1
    while [ "$i" -le "$n" ]; do
        (
            cd "$W/par" || exit 1
            echo "$i" >"p$i"
            timeout -k 5 90 smbclient //127.0.0.1/data -p $PORT -U "hal%$PW" -m SMB3_11 \
                --option="$opt" -c "put p$i par$i; get par$i back$i" >/dev/null 2>&1
            echo $? >"rc$i"
        ) &
        pids="$pids $!"
        i=$((i + 1))
    done
    # shellcheck disable=SC2086
    wait $pids
    bad=0
    i=1
    while [ "$i" -le "$n" ]; do
        if [ "$(cat "$W/par/rc$i")" != 0 ] || ! cmp -s "$W/par/p$i" "$W/par/back$i"; then bad=$((bad + 1)); fi
        i=$((i + 1))
    done
    echo "$bad of $n sessions failed"
    [ "$bad" -eq 0 ]
}

parallel_100() { parallel_sessions 100; }
parallel_20_encrypted() { parallel_sessions 20 enc; }

# login TOKEN: the HTTP status of a console sign-in with TOKEN; the
# session token it returns, on success, goes in $W/auth.hdr as a header.
# Tokens reach curl in files (0600), not its arguments, and aren't printed.
login() {
    (umask 077; printf '{"token":"%s"}' "$1" >"$W/login.body")
    code=$(curl -s --max-time $LIMIT -o "$W/login.json" -w '%{http_code}' -H 'X-Zsmbd: 1' \
        -H 'Content-Type: application/json' --data @"$W/login.body" \
        http://127.0.0.1:8445/api/login)
    rm -f "$W/login.body"
    if [ "$code" = 200 ]; then
        (umask 077; sed -n 's/.*"session":"\([0-9a-f]*\)".*/Authorization: Bearer \1/p' "$W/login.json" >"$W/auth.hdr")
    fi
    rm -f "$W/login.json"
    echo "$code"
}

# api METHOD PATH [BODY]: a signed-in console request.
api() {
    curl -s --max-time $LIMIT -H @"$W/auth.hdr" -H 'X-Zsmbd: 1' \
        -H 'Content-Type: application/json' \
        -X "$1" ${3:+--data "$3"} "http://127.0.0.1:8445$2"
}

web_sign_in_with_printed_token() {
    tok=$(sed -n 's/.*#token=\([0-9a-f]*\).*/\1/p' "$W/web.log" | tail -n 1)
    echo "token found: $([ ${#tok} -eq 64 ] && echo yes || echo no)"
    [ "$(login "${tok}0")" = 401 ] && [ "$(login "$tok")" = 200 ]
}

# The console reaches serve's lists, ephemeral entries included, through
# the control socket; here, the stored shares.
web_lists_serve_shares() {
    out=$(api GET /api/shares)
    echo "$out"
    echo "$out" | grep -q '"name":"rodata"'
}

ephemeral_share_cannot_take_stored_name() {
    out=$(timeout -k 5 $LIMIT "$BIN" --config "$W/zsmbd.conf" serve --smb 127.0.0.1:0 --share "data $W/pub" 2>&1 </dev/null)
    echo "$out"
    echo "$out" | grep -q 'a stored entry has that name'
}

encryption_in_use() {
    cd "$W/local" || return 1
    out=$(timeout -k 5 $LIMIT smbclient //127.0.0.1/data -p $PORT -U "hal%$PW" -m SMB3_11 -d 10 -c ls 2>&1)
    echo "$out" | grep -c 'Encrypted SMB2 message'
    echo "$out" | grep -q 'smb2_signing_encrypt_pdu: Encrypted SMB2 message'
}

guest_reads_when_signing_off() {
    anon pub "get g.txt $W/local/g.out" >/dev/null 2>&1 && [ "$(cat "$W/local/g.out")" = hi ]
}

guest_refused_on_other_shares() {
    out=$(anon data ls 2>&1)
    echo "$out"
    echo "$out" | grep -q NT_STATUS_ACCESS_DENIED
}

no_guest_warning_when_signing_off() {
    ! grep -q "allows guests" "$W/server.log"
}

# ---- kernel client (needs mount privileges)

M="$W/mnt"

kernel_mount() {
    mount -t cifs //127.0.0.1/data "$M" -o "port=$PORT,vers=3.1.1,username=hal,password=$PW"
}

kernel_dialect() {
    grep -q 'Dialect 0x311' /proc/fs/cifs/DebugData
}

kernel_cp_a() {
    mkdir -p "$W/src/a/b"
    i=1
    while [ $i -le 50 ]; do echo "$i" >"$W/src/a/b/f$i"; i=$((i + 1)); done
    head -c 5000000 /dev/urandom >"$W/src/a/big"
    cp -a "$W/src/a" "$M/cp" && diff -r "$W/src/a" "$M/cp"
}

kernel_rsync() {
    rsync -a "$W/src/a/" "$M/rs/" && diff -r "$W/src/a" "$M/rs"
}

kernel_git_clone() {
    r="$W/repo"
    git init -q "$r" && echo x >"$r/f" && git -C "$r" add f &&
        git -C "$r" -c user.name=a -c user.email=a@b commit -qm x &&
        git clone -q "$r" "$M/gitc" && [ -z "$(git -C "$M/gitc" status --porcelain)" ] &&
        git -C "$M/gitc" fsck
}

# The big write bypasses the client's page cache (oflag=direct): with
# client and server on one host, the client's dirty pages throttle the
# server's own writes (balance_dirty_pages) while only the server can
# clean them, and a stall past CIFS's 15 s send limit made the client
# reconnect (EAGAIN at close).
kernel_dd() {
    dd if=/dev/urandom of="$M/big" bs=1M count=200 oflag=direct &&
        dd if=/dev/urandom of="$M/small" bs=512 count=4000 &&
        dd if="$M/big" of=/dev/null bs=1M && dd if="$M/small" of=/dev/null bs=100
}

kernel_truncate_touch() {
    truncate -s 10M "$M/tr" && [ "$(stat -c %s "$M/tr")" = 10485760 ] &&
        truncate -s 100 "$M/tr" && [ "$(stat -c %s "$M/tr")" = 100 ] &&
        touch -d '2020-01-02 03:04:05' "$M/tt" &&
        [ "$(stat -c %y "$M/tt" | cut -c1-19)" = '2020-01-02 03:04:05' ]
}

# The kernel lists extended attributes for ls -l; an error status other
# than "none" once made every entry fail with EIO, which ls reports on
# stderr and still exits 0.
kernel_ls_l_and_df() {
    err=$( (ls -l "$M/cp" >/dev/null; ls -ld "$M/cp/big" >/dev/null) 2>&1)
    echo "$err"
    [ -z "$err" ] && df "$M"
}

kernel_rename_dir() {
    mkdir "$M/d1" && touch "$M/d1/f" && mv "$M/d1" "$M/d2" && [ -e "$M/d2/f" ]
}

# git trees once left a directory behind (a leaked rmdir handle).
kernel_rm_rf_after_clone() {
    n=1
    while [ $n -le 4 ]; do
        git clone -q "$W/repo" "$M/g$n" && rm -rf "${M:?}/g$n" || return 1
        n=$((n + 1))
    done
    rm -rf "${M:?}/cp" "${M:?}/rs" "${M:?}/gitc"
}

kernel_flock() {
    ( exec 9>"$M/lock" && flock -n 9 ) &&
        ( exec 9>"$M/lock2" && flock -n 9 && ( exec 8>"$M/lock2" && ! flock -n 8 ) )
}

kernel_fcntl_lock() {
    cat >"$W/lock.py" <<'PY'
import fcntl, os, sys
f = open(sys.argv[1], "w")
fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
pid = os.fork()
if pid == 0:
    g = open(sys.argv[1], "w")
    try:
        fcntl.lockf(g, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os._exit(1)
    except OSError:
        os._exit(0)
_, st = os.waitpid(pid, 0)
sys.exit(os.WEXITSTATUS(st))
PY
    python3 "$W/lock.py" "$M/plock"
}

# Control socket, with a client mounted: tightening drops it; relaxing
# leaves it on the old rules until it reconnects.
control_readonly_denies() {
    Z share data ro >/dev/null && sleep 1 && refused touch "$M/ro1"
}

control_relax_keeps_old_view() {
    Z share data rw >/dev/null && sleep 1 && refused touch "$M/ro2"
}

control_remount_picks_up_change() {
    umount "$M" && kernel_mount && touch "$M/rw1"
}

control_nopasswd_drops_client() {
    printf '\n' | Z user hal nopasswd >/dev/null 2>&1 && sleep 1 && refused ls "$M" >/dev/null 2>&1
}

web_activity_shows_mount() {
    out=$(api GET /api/activity)
    echo "$out" | cut -c1-300
    echo "$out" | grep -q '"share":"data"'
}

web_readonly_drops_mount() {
    out=$(api PUT /api/shares "{\"name\":\"data\",\"path\":\"$W/data\",\"read_only\":true}")
    echo "$out"
    echo "$out" | grep -q '"disconnected":1' && sleep 1 && refused touch "$M/ro3"
}

# ---- serve --run-as: root binds port 445, then runs as $AS

AS=nobody
U="$W/as"

# as_user COMMAND...: COMMAND as $AS, with $AS's groups.
as_user() {
    setpriv --reuid="$AS" --regid="$(id -g "$AS")" --init-groups "$@"
}

root_serve_warns() {
    grep -q "serve runs as root" "$W/server.log"
}

start_as_user() {
    # Port 445, which only root may bind; then $AS. An ephemeral share,
    # which only serve knows, shows whether the CLI reached it.
    "$BIN" --config "$U/zsmbd.conf" serve \
        --smb 127.0.0.1:445 --run-as "$AS" --share "eph $U/data" \
        >"$W/as.log" 2>&1 &
    SP=$!
    n=0
    until grep -qF "zsmbd: running as $AS" "$W/as.log" 2>/dev/null; do
        n=$((n + 1))
        if [ $n -gt 100 ] || ! kill -0 "$SP" 2>/dev/null; then
            echo "zsmbd --run-as did not start:"
            cat "$W/as.log"
            exit 1
        fi
        sleep 0.1
    done
}

# Every thread's real, effective, saved, and file-system IDs are $AS's,
# and no capability is left.
as_user_ids() {
    uid=$(id -u "$AS")
    gid=$(id -g "$AS")
    ok=1
    for s in /proc/"$SP"/task/*/status; do
        grep -E '^(Uid|Gid|CapEff|CapPrm):' "$s"
        grep -qE "^Uid:[[:space:]]+$uid[[:space:]]+$uid[[:space:]]+$uid[[:space:]]+$uid\$" "$s" || ok=0
        grep -qE "^Gid:[[:space:]]+$gid[[:space:]]+$gid[[:space:]]+$gid[[:space:]]+$gid\$" "$s" || ok=0
        grep -qE '^CapEff:[[:space:]]+0+$' "$s" || ok=0
        grep -qE '^CapPrm:[[:space:]]+0+$' "$s" || ok=0
    done
    [ $ok = 1 ] && ! grep -q "serve runs as root" "$W/as.log"
}

as_user_owns_new_files() {
    cd "$W/local" || return 1
    timeout -k 5 $LIMIT smbclient //127.0.0.1/data -p 445 -U "hal%$PW" -m SMB3_11 -c "put tiny.txt new.txt" &&
        ls -ln "$U/data/new.txt" &&
        [ "$(stat -c %u:%g "$U/data/new.txt")" = "$(id -u "$AS"):$(id -g "$AS")" ]
}

# As $AS, a file with another hard link is served where only $AS (or
# root) could have made the link: a root serve refuses every one.
as_user_serves_hard_links() {
    printf 'linked\n' >"$U/data/linked.txt"
    ln -f "$U/data/linked.txt" "$U/data/linked2.txt"
    chown "$AS" "$U/data/linked.txt"
    cd "$W/local" || return 1
    rm -f got.txt
    timeout -k 5 $LIMIT smbclient //127.0.0.1/data -p 445 -U "hal%$PW" -m SMB3_11 -c "get linked2.txt got.txt" &&
        grep -q linked got.txt
}

# ...but not in a directory anyone can write, where another local user
# could have linked in a file of $AS's from elsewhere on the volume.
as_user_refuses_others_hard_links() {
    mkdir -p "$U/data/drop"
    chmod 1777 "$U/data/drop"
    printf 'private\n' >"$U/private.txt"
    chown "$AS" "$U/private.txt"
    ln -f "$U/private.txt" "$U/data/drop/key.txt"
    cd "$W/local" || return 1
    rm -f got.txt
    out=$(timeout -k 5 $LIMIT smbclient //127.0.0.1/data -p 445 -U "hal%$PW" -m SMB3_11 -c "get drop/key.txt got.txt" 2>&1)
    echo "$out"
    echo "$out" | grep -q NT_STATUS_ACCESS_DENIED && [ ! -s got.txt ]
}

as_user_cli_reaches_socket() {
    ls -ln "$U/zsmbd.conf.sock"
    out=$(as_user "$BIN" --config "$U/zsmbd.conf" share 2>&1)
    echo "$out"
    echo "$out" | grep -q '^# share eph ' && [ "$(stat -c %u "$U/zsmbd.conf.sock")" = "$(id -u "$AS")" ]
}

as_user_stops() {
    stop_pid "$SP"
    st=$?
    SP=
    [ "$st" -eq 0 ]
}

# A config file $AS can't read fails at startup, with exit status 1.
as_user_unreadable_config_fails() {
    chown root "$U/zsmbd.conf"
    timeout -k 5 $LIMIT "$BIN" --config "$U/zsmbd.conf" --socket none serve --smb 127.0.0.1:0 --run-as "$AS" </dev/null >"$W/as2.log" 2>&1
    st=$?
    chown "$AS" "$U/zsmbd.conf"
    cat "$W/as2.log"
    [ "$st" -eq 1 ] && grep -q "cannot read $U/zsmbd.conf" "$W/as2.log"
}

as_user_needs_root() {
    out=$(timeout -k 5 $LIMIT setpriv --reuid="$AS" --regid="$(id -g "$AS")" --init-groups "$BIN" serve --smb 127.0.0.1:0 --run-as root </dev/null 2>&1)
    st=$?
    echo "$out"
    [ "$st" -eq 1 ] && echo "$out" | grep -q -- "--run-as needs root"
}

# ---------------------------------------------------------------- run

mkdir -p "$W/data" "$W/ro" "$W/pub" "$W/mnt" "$W/local"
echo hello >"$W/ro/r.txt"
echo hi >"$W/pub/g.txt"

setup Z share data "$W/data"
setup Z share rodata "$W/ro" ro
setup Z share pub "$W/pub" guest
printf '%s\n' "$PW" | setup Z user hal passwd
start_server
start_web

cd "$W/local" || exit 1
echo tiny >tiny.txt
head -c 104857600 /dev/urandom >big.bin
i=1
while [ $i -le 100 ]; do echo "$i" >"s$i.txt"; i=$((i + 1)); done

echo "== smbclient (signing required)"
t big-file big_file
t basic-operations basic_operations
t many-small-files many_small_files
t unicode-and-long-names unicode_and_long_names
t wrong-password-refused wrong_password_refused
t read-only-share-denies-writes read_only_share_denies_writes
t guest-warning-logged guest_warning_logged
t guests-refused-while-signing-required guests_refused_while_signing_required
t root-serve-warns root_serve_warns
t parallel-100-sessions parallel_100
t web-sign-in-with-printed-token web_sign_in_with_printed_token
t web-lists-serve-shares web_lists_serve_shares
t ephemeral-share-cannot-take-stored-name ephemeral_share_cannot_take_stored_name

echo "== kernel CIFS client"
# skip_kernel WHY: a skip, or a failure when the kernel tests are required.
skip_kernel() {
    if [ -n "${INTEROP_REQUIRE_KERNEL:-}" ]; then
        nfail=$((nfail + 1))
        echo "FAIL kernel client: $1"
    else
        nskip=$((nskip + 1))
        echo "SKIP kernel client: $1"
    fi
}

modprobe cifs 2>/dev/null
if ! grep -qw cifs /proc/filesystems || ! command -v mount.cifs >/dev/null; then
    skip_kernel "no CIFS support here (need root, the cifs module, and cifs-utils)"
elif ! kernel_mount >"$W/out.mount" 2>&1; then
    skip_kernel "mount failed: $(cat "$W/out.mount")"
else
    t kernel-dialect-3.1.1 kernel_dialect
    t kernel-cp-a kernel_cp_a
    t kernel-rsync kernel_rsync
    t kernel-git-clone kernel_git_clone
    t kernel-dd kernel_dd
    t kernel-truncate-touch kernel_truncate_touch
    t kernel-ls-l-and-df kernel_ls_l_and_df
    t kernel-rename-dir kernel_rename_dir
    t kernel-rm-rf-after-clone kernel_rm_rf_after_clone
    t kernel-flock kernel_flock
    if command -v python3 >/dev/null; then
        t kernel-fcntl-lock kernel_fcntl_lock
    else
        nskip=$((nskip + 1))
        echo "SKIP kernel-fcntl-lock: no python3"
    fi
    echo "== control socket, kernel client mounted"
    t control-readonly-denies control_readonly_denies
    t control-relax-keeps-old-view control_relax_keeps_old_view
    t control-remount-picks-up-change control_remount_picks_up_change
    t web-activity-shows-mount web_activity_shows_mount
    t web-readonly-drops-mount web_readonly_drops_mount
    Z share data rw >/dev/null
    t control-nopasswd-drops-client control_nopasswd_drops_client
    umount "$M" 2>/dev/null
fi

echo "== smbclient (encryption required)"
stop_server
printf '%s\n' "$PW" | setup Z user hal passwd
setup Z set encrypt yes
start_server
t encryption-in-use encryption_in_use
t parallel-20-encrypted parallel_20_encrypted

echo "== smbclient (signing off, guests)"
stop_server
Z set encrypt no >/dev/null
Z set signing_required no >/dev/null
start_server
t guest-reads-when-signing-off guest_reads_when_signing_off
t guest-refused-on-other-shares guest_refused_on_other_shares
t no-guest-warning-when-signing-off no_guest_warning_when_signing_off

echo "== stopping"
stop_server
t web-stops-cleanly web_stops_cleanly

echo "== serve --run-as $AS"
# $AS reaches its own files through $W.
chmod 711 "$W"
mkdir -p "$U/data"
chown "$AS" "$U/data"
# $AS's config: a share, and the users of the one above.
printf 'share data "%s"\n' "$U/data" >"$U/zsmbd.conf"
grep '^user ' "$W/zsmbd.conf" >>"$U/zsmbd.conf"
chown "$AS" "$U/zsmbd.conf"
chmod 600 "$U/zsmbd.conf"
t as-user-needs-root as_user_needs_root
t as-user-unreadable-config-fails as_user_unreadable_config_fails
start_as_user
t as-user-ids as_user_ids
t as-user-owns-new-files as_user_owns_new_files
t as-user-serves-hard-links as_user_serves_hard_links
t as-user-refuses-others-hard-links as_user_refuses_others_hard_links
t as-user-cli-reaches-socket as_user_cli_reaches_socket
t as-user-stops as_user_stops

echo
echo "$npass passed, $nfail failed, $nskip skipped"
if [ "$nfail" -gt 0 ]; then
    echo "--- server log"
    tail -n 30 "$W/server.log"
    exit 1
fi
