#!/bin/sh
# Checks the input validation of agent/install.sh and the escaping helpers of
# agent/labwarden-agent.sh. scripts/test.sh runs it in busybox and debian
# containers with the repository mounted at /mnt.
set -eu
cd /mnt
fails=0
check() { # check <description> <expected exit: 0|1> <command...>
	_d=$1 _want=$2
	shift 2
	if ("$@") >/dev/null 2>&1; then _got=0; else _got=1; fi
	if [ "$_got" = "$_want" ]; then echo "ok   $_d"; else echo "FAIL $_d" && fails=$((fails + 1)); fi
}

LABWARDEN_INSTALL_SELFTEST=1
. agent/install.sh
set +e

nl='
'
good() {
	LABWARDEN_URL=http://labwarden.lan:8080 LABWARDEN_TOKEN=vxe_0123456789abcdef0123
	LABWARDEN_HOST='' LABWARDEN_GROUP='' LABWARDEN_CRON='' LABWARDEN_SCHEDULE='' LABWARDEN_SCAN_PATHS='' LABWARDEN_INTERVAL=''
	LABWARDEN_SCAN_DOCKER='' LABWARDEN_DOCKER_URL='' LABWARDEN_CA_FILE=''
}
with() { good && eval "$1" && validate; } # with <assignments>: validate a good config changed by them
check "good settings pass" 0 with ':'
check "https URL and IPv6 host pass" 0 with 'LABWARDEN_URL=https://[fd00::1]:8443/labwarden'
check "a group with a quote passes (it is quoted)" 0 with "LABWARDEN_GROUP=\"bob's lab\""
check "cron with five fields passes" 0 with 'LABWARDEN_CRON="5 */6 * * 1-5"'
check "systemd calendar passes" 0 with 'LABWARDEN_SCHEDULE="*-*-* 00/6:00:00"'
check "ftp URL fails" 1 with 'LABWARDEN_URL=ftp://x'
check "URL with a quote fails" 1 with "LABWARDEN_URL=\"http://x/'\""
check "URL with a space fails" 1 with 'LABWARDEN_URL="http://x y"'
check "token with a quote fails" 1 with "LABWARDEN_TOKEN=\"vxe_0123456789abcdef'x\""
check "short token fails" 1 with 'LABWARDEN_TOKEN=vxe_1'
check "host name with a slash fails" 1 with 'LABWARDEN_HOST=a/b'
check "group with a newline fails" 1 with 'LABWARDEN_GROUP="a${nl}b"'
check "cron with a newline fails" 1 with 'LABWARDEN_CRON="5 * * * *${nl}* * * * * root sh"'
check "cron with a command fails" 1 with 'LABWARDEN_CRON="5 * * * * root"'
check "systemd calendar with a newline fails" 1 with 'LABWARDEN_SCHEDULE="daily${nl}ExecStart=/bin/sh"'
check "interval with letters fails" 1 with 'LABWARDEN_INTERVAL=6h'
check "scan docker yes fails" 1 with 'LABWARDEN_SCAN_DOCKER=yes'
check "socket proxy URL passes" 0 with 'LABWARDEN_DOCKER_URL=tcp://socket-proxy:2375'
check "http socket proxy URL fails" 1 with 'LABWARDEN_DOCKER_URL=http://socket-proxy:2375'
check "socket proxy URL with a path fails" 1 with 'LABWARDEN_DOCKER_URL=tcp://x:2375/../v1'
check "readable CA file passes" 0 with 'LABWARDEN_CA_FILE=/etc/hostname'
check "missing CA file fails" 1 with 'LABWARDEN_CA_FILE=/nonexistent.pem'
check "plain http to a LAN host warns" 0 plain_http_remote http://labwarden.lan:8080
check "plain http to loopback does not warn" 1 plain_http_remote http://127.0.0.1:8080/x
check "plain http to [::1] does not warn" 1 plain_http_remote 'http://[::1]:8080'
check "https does not warn" 1 plain_http_remote https://labwarden.lan
check "shq survives quotes" 0 sh -c ". /dev/stdin; [ \"\$v\" = \"a'b \\\$(id)\" ]" <<EOT
v=$(shq "a'b \$(id)")
EOT

# Re-running install.sh over an earlier install: agent.env gives the defaults,
# this run's environment (even an empty value) wins, validate checks the result.
T=$(mktemp -d)
A=$T/agent.env
cat >"$A" <<'EOT'
LABWARDEN_URL='https://labwarden.lan:8443'
LABWARDEN_TOKEN='vxe_0123456789abcdef0123'
LABWARDEN_HOST='web1'
LABWARDEN_GROUP='bob'\''s lab'
LABWARDEN_SCAN_PATHS='/opt /srv'
LABWARDEN_CA_FILE='/etc/hostname'
LABWARDEN_DOCKER_URL='tcp://socket-proxy:2375'
LABWARDEN_EXCLUDES=''
LABWARDEN_DOCKER_LABEL='labwarden.scan=true'
PATH='/nonexistent'
EOT
chmod 600 "$A"
printf '[Timer]\nOnCalendar=*-*-* 02:00:00\n' >"$T/timer"
printf 'SHELL=/bin/sh\n17 */6 * * * root /usr/local/bin/labwarden-agent >>/var/log/labwarden-agent.log 2>&1\n' >"$T/cron"
after() { # after <agent.env> <assignments> <command...>: merge the file under them, validate, run the command
	_f=$1 _a=$2
	shift 2
	# shellcheck disable=SC2086
	unset $SETTINGS
	KEPT=""
	eval "$_a"
	load_stored "$_f" && stored_schedule "$T/timer" "$T/cron" && validate && "$@"
}
check "update: stored URL, token, host, group kept" 0 after "$A" : eval '[ "$LABWARDEN_URL" = https://labwarden.lan:8443 ] &&
	[ "$LABWARDEN_TOKEN" = vxe_0123456789abcdef0123 ] && [ "$LABWARDEN_HOST" = web1 ] && [ "$LABWARDEN_GROUP" = "bob'"'"'s lab" ]'
check "update: stored CA file, socket proxy, scan paths kept" 0 after "$A" : eval '[ "$LABWARDEN_CA_FILE" = /etc/hostname ] &&
	[ "$LABWARDEN_DOCKER_URL" = tcp://socket-proxy:2375 ] && [ "$LABWARDEN_SCAN_PATHS" = "/opt /srv" ]'
check "update: hand-added agent settings kept, empty excludes too" 0 after "$A" : eval '[ "$LABWARDEN_DOCKER_LABEL" = labwarden.scan=true ] &&
	[ -n "${LABWARDEN_EXCLUDES+x}" ] && [ -z "$LABWARDEN_EXCLUDES" ]'
check "update: the file's PATH is not taken" 0 after "$A" : eval '[ "$PATH" != /nonexistent ]'
check "update: kept settings are named, values are not" 0 after "$A" : eval '
	case "$KEPT" in *vxe_* | *web1*) exit 1 ;; *" LABWARDEN_TOKEN"*" LABWARDEN_HOST"*) ;; *) exit 1 ;; esac'
check "update: a setting in the environment wins" 0 after "$A" 'LABWARDEN_HOST=web2 LABWARDEN_TOKEN=vxe_abcdefabcdefabcdef' eval '
	[ "$LABWARDEN_HOST" = web2 ] && [ "$LABWARDEN_TOKEN" = vxe_abcdefabcdefabcdef ] && case "$KEPT" in *HOST* | *TOKEN*) exit 1 ;; esac'
check "update: an empty setting in the environment wins" 0 after "$A" 'LABWARDEN_SCAN_PATHS=""' eval '
	[ -n "${LABWARDEN_SCAN_PATHS+x}" ] && [ -z "$LABWARDEN_SCAN_PATHS" ]'
check "update: old timer schedule kept" 0 after "$A" : eval '[ "$LABWARDEN_SCHEDULE" = "*-*-* 02:00:00" ]'
check "update: old cron schedule kept" 0 after "$A" : eval '[ "$LABWARDEN_CRON" = "17 */6 * * *" ]'
check "update: an empty schedule in the environment wins" 0 after "$A" 'LABWARDEN_CRON="" LABWARDEN_SCHEDULE=""' eval '
	[ -z "$LABWARDEN_CRON$LABWARDEN_SCHEDULE" ]'
printf 'LABWARDEN_URL=http://x:8080\nLABWARDEN_SCHEDULE=daily\n' >"$T/sched.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_GROUP='a\nb'\n" >"$T/ctrl.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_CRON='5 * * * *\n* * * * * root sh'\n" >"$T/cron.env"
printf "LABWARDEN_URL=http://x:8080\nLABWARDEN_DOCKER_SOCK='/run/d\033[31m.sock'\n" >"$T/esc.env"
chmod 600 "$T"/*.env
check "update: a stored schedule beats the old timer" 0 after "$T/sched.env" : eval '[ "$LABWARDEN_SCHEDULE" = daily ]'
check "update: a stored newline is refused" 1 after "$T/ctrl.env" : true
check "update: a stored cron line with a newline is refused" 1 after "$T/cron.env" : true
check "update: a stored hand-added setting with a control character is refused" 1 after "$T/esc.env" : true
printf '[Timer]\nOnCalendar=daily;id\n' >"$T/timer"
check "update: an odd old timer schedule is ignored" 0 after "$A" : eval '[ -z "${LABWARDEN_SCHEDULE:-}" ]'
chmod 620 "$A"
check "update: a group-writable agent.env is refused" 1 after "$A" : true
chmod 602 "$A"
check "update: a world-writable agent.env is refused" 1 after "$A" : true
chmod 600 "$A" && chown 1000 "$A"
check "update: an agent.env not owned by root is refused" 1 after "$A" : true
mkdir "$T/state"
check "token needed before enrollment" 0 need_token "$T/state"
printf vxa_x >"$T/state/credential" && printf web1 >"$T/state/credential.host"
check "no token needed once enrolled" 1 eval 'LABWARDEN_HOST=web1 && need_token "$T/state"'
check "token needed under a new host name" 0 eval 'LABWARDEN_HOST=web2 && need_token "$T/state"'
rm -rf "$T"
check "a fresh install without a token stops before any download" 0 sh -c '
	[ ! -e /etc/labwarden/agent.env ] && [ ! -e /var/lib/labwarden/credential ] || exit 1
	! env -u LABWARDEN_TOKEN LABWARDEN_URL=http://labwarden.lan:8080 sh agent/install.sh >/tmp/lwi.out 2>&1 &&
	grep -q "set LABWARDEN_TOKEN" /tmp/lwi.out'

eval "$(sed -n '/^json_str()/,/^}/p; /^printable()/,/^}/p; /^auth_header()/,/^}/p; /^docker_url_ok()/,/^}/p' agent/labwarden-agent.sh)"
check "agent: socket proxy URL passes" 0 docker_url_ok tcp://socket-proxy:2375
check "agent: socket proxy IPv6 URL passes" 0 docker_url_ok 'tcp://[fd00::2]:2375'
check "agent: socket proxy URL with a path fails" 1 docker_url_ok tcp://x:2375/v1
check "agent: socket proxy URL with a space fails" 1 docker_url_ok 'tcp://x 2375'
check "agent: empty socket proxy host fails" 1 docker_url_ok tcp://
check "agent: unix URL fails" 1 docker_url_ok unix:///var/run/docker.sock
esc=$(printf '\033')
check "json_str drops control characters" 0 test "$(json_str "a${esc}[31m\"b\\")" = '"a[31m\"b\\"'
check "json_str turns newlines into spaces" 0 test "$(json_str "a${nl}b")" = '"a b"'
tmp=$(mktemp -d)
check "auth_header writes a header" 0 sh -c "$(sed -n '/^auth_header()/,/^}/p' agent/labwarden-agent.sh)
auth_header vxa_ok $tmp/h && [ \"\$(cat $tmp/h)\" = 'Authorization: Bearer vxa_ok' ]"
check "auth_header refuses a newline" 1 auth_header "vxa_ok${nl}X-Evil: 1" "$tmp/h2"
check "auth_header refuses an empty secret" 1 auth_header "" "$tmp/h3"
rm -rf "$tmp"

# host_os reads /etc/os-release of this throwaway container.
eval "$(sed -n '/^os_release()/,/^}/p; /^host_os()/,/^}/p' agent/labwarden-agent.sh)"
cp /etc/os-release /tmp/os-release.orig
printf 'NAME="Plain OS"\nPRETTY_NAME="Plain OS 1 (x)"\n' >/etc/os-release
check "host_os reads PRETTY_NAME" 0 test "$(host_os)" = "Plain OS 1 (x)"
printf "NAME='Plain OS'\nID=plain\n" >/etc/os-release
check "host_os falls back to NAME" 0 test "$(host_os)" = "Plain OS"
printf 'PRETTY_NAME="$(id)"\n' >/etc/os-release
check "host_os never runs os-release" 0 test "$(host_os)" = '$(id)'
cp /tmp/os-release.orig /etc/os-release

# docker_inventory over the docker CLI (no jq): every container, even two on
# one image, and an image that cannot be inspected still lists its container.
eval "$(sed -n '/^docker_inventory()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
export LABWARDEN_DOCKER_LABEL=''
mkdir "$WORK/bin"
cat >"$WORK/bin/docker" <<'EOT'
#!/bin/sh
case "$1 $2" in
"ps -q") printf 'c1\nc2\n' ;;
"inspect --format")
	case "$3" in
	*container*) printf '"container":"/%s","ref":"nginx:1.27","image_id":"sha256:%s"' "$4" "$4" ;;
	*) printf 'sha256:%s\n' "$4" ;;
	esac ;;
"image inspect")
	[ "$5" = sha256:c1 ] || exit 1
	printf '"repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"' ;;
*) exit 1 ;;
esac
EOT
chmod +x "$WORK/bin/docker"
want='[{"container":"/c1","ref":"nginx:1.27","image_id":"sha256:c1","repo_digests":["nginx@sha256:d"],"created":"2026-03-01T10:00:00Z"},{"container":"/c2","ref":"nginx:1.27","image_id":"sha256:c2","repo_digests":[],"created":""}]'
check "docker_inventory lists every container" 0 test "$(PATH="$WORK/bin" docker_inventory)" = "$want"
# A container that cannot be inspected (Docker restarting) fails the whole
# list, so the dashboard keeps the last one instead of dropping containers.
mkdir "$WORK/bad"
cat >"$WORK/bad/docker" <<EOT
#!/bin/sh
[ "\$1" = inspect ] && [ "\$4" = c2 ] && exit 1
exec "$WORK/bin/docker" "\$@"
EOT
chmod +x "$WORK/bad/docker"
check "docker_inventory fails when a container cannot be inspected" 1 env PATH="$WORK/bad" /bin/sh -c "WORK=$WORK; $(sed -n '/^docker_inventory()/,/^}/p' agent/labwarden-agent.sh)
docker_inventory"
check "docker_inventory fails without docker or jq" 1 sh -c "PATH=/nonexistent; $(sed -n '/^docker_inventory()/,/^}/p' agent/labwarden-agent.sh)
docker_inventory"
rm -rf "$WORK"

# run_status against a dashboard older than the agent: the run with the
# container list gets 400, so it is sent once more without the list.
eval "$(sed -n '/^run_status()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
export LABWARDEN_HOST=h KIND=docker LABWARDEN_GROUP=g AGENT_VERSION=x LABWARDEN_INTERVAL=1 RUN_ID=r
host_os() { echo os; }
host_ip() { echo ip; }
log() { echo "$1 $2" >>"$WORK/log"; }
api() { # copies each body aside (api runs in $(...), so the count lives in files)
	_n=$(find "$WORK" -name 'sent*' | wc -l)
	cp "$3" "$WORK/sent$_n.json"
	if grep -q '"images"' "$3"; then printf 400 && return 22; fi
	printf 202
}
check "run_status falls back to a run without images" 0 run_status ok finished '[]' '[{"container":"c"}]'
check "the first run carried the images" 0 grep -q '"images":\[{"container":"c"}\]}$' "$WORK/sent0.json"
check "the second run left them out" 1 grep -q images "$WORK/sent1.json"
check "the fallback was logged" 0 grep -q "^warn .*without it" "$WORK/log"
rm -rf "$WORK"

# What reaches Syft in a whole agent run (stub syft, unreachable dashboard):
# no file hashes and GOGC=50 unless configured, at low priority.
SY=$(mktemp -d)
cat >"$SY/syft" <<EOT
#!/bin/sh
[ "\$1" = version ] && exit 0
echo "\${SYFT_FILE_METADATA_SELECTION:-unset} \${GOGC:-unset} \$(nice)" >"$SY/env"
echo '{}'
EOT
chmod +x "$SY/syft"
syft_run() { # syft_run [VAR=value...]: one agent run, prints what syft saw
	rm -f "$SY/env"
	env -u GOGC -u SYFT_FILE_METADATA_SELECTION "$@" SYFT="$SY/syft" LABWARDEN_STATE="$SY/state" ENV_FILE=/nonexistent \
		LABWARDEN_URL=http://127.0.0.1:9 LABWARDEN_TOKEN=vxe_0123456789abcdef0123 LABWARDEN_SCAN_PATHS="$SY" \
		LABWARDEN_SCAN_DOCKER=false sh agent/labwarden-agent.sh >/dev/null 2>&1
	cat "$SY/env"
}
check "syft runs without file hashes, with GOGC=50, at nice 10" 0 test "$(syft_run)" = "none 50 10"
check "configured file selection and GOGC win" 0 test "$(syft_run SYFT_FILE_METADATA_SELECTION=all GOGC=100)" = "all 100 10"
check "GOGC reaches syft only" 0 sh -c "! grep -q '^export GOGC\|^GOGC=' agent/labwarden-agent.sh"
rm -rf "$SY"

# The scan runs at a lower priority, unless the scheduler already lowered the
# agent (the systemd unit sets Nice=10).
lc=$(sed -n '/^lower_cmd()/,/^}/p' agent/labwarden-agent.sh)
check "lower_cmd lowers a normal-priority agent" 0 sh -c "$lc
case \"\$(lower_cmd)\" in 'nice -n 10' | 'nice -n 10 ionice -c 3') ;; *) exit 1 ;; esac"
check "lower_cmd leaves an already lowered agent alone" 0 nice -n 10 sh -c "$lc
[ -z \"\$(lower_cmd)\" ]"
check "a lowered command still runs" 0 sh -c "$lc
\$(lower_cmd) true"

# A restarted container often hands the new run the pid of the run that was
# killed holding the lock; exec keeps $$, so the lock names the agent itself.
check "a lock holding the agent's own pid is stale" 0 sh -c '
	mkdir -p /tmp/lws/agent.lock && rm -f /tmp/lws/out
	sh -c "echo \$\$ >/tmp/lws/agent.lock/pid && LABWARDEN_STATE=/tmp/lws LABWARDEN_URL=http://127.0.0.1:9 \
		LABWARDEN_TOKEN=vxe_0123456789abcdef0123 ENV_FILE=/nonexistent exec sh agent/labwarden-agent.sh" >/tmp/lws/out 2>&1
	grep -q "removing stale lock" /tmp/lws/out'

# export_container fails when the export or tar fails (#66: tar under
# RestrictSUIDSGID unpacked only empty directories, and the scan found nothing).
eval "$(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
mkdir -p "$WORK/src/etc" "$WORK/stub" "$WORK/bin"
echo ID=test >"$WORK/src/etc/os-release"
head -c 200000 /dev/urandom >"$WORK/src/etc/big"
(cd "$WORK/src" && tar -cf "$WORK/good.tar" etc)
head -c 100000 "$WORK/good.tar" >"$WORK/cut.tar"
(cd "$WORK/src" && rm -f etc/os-release etc/big && mkdir -p tmp && tar -cf "$WORK/noetc.tar" tmp)
printf '#!/bin/sh\nexit 0\n' >"$WORK/stub/jq"
printf '#!/bin/sh\nmkdir -p "$4/etc"\necho "tar: ./etc/os-release: Cannot open: Function not implemented" >&2\nexit 2\n' >"$WORK/bin/tar"
chmod +x "$WORK/stub/jq" "$WORK/bin/tar"
EXPORT=good.tar
docker_api() { # docker_api <path> -o <file>: the stream is $EXPORT
	[ "$EXPORT" != none ] || { echo "curl: (22) 404" >&2 && return 22; }
	cp "$WORK/$EXPORT" "$3"
}
unpack() { # unpack <export> [PATH prefix]: export_container into a fresh dir
	rm -rf "${WORK:?}/root"
	EXPORT=$1 PATH="${2:+$2:}$WORK/stub:$PATH" export_container c1 "$WORK/root"
}
check "export_container unpacks a valid export" 0 sh -c "$(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
	WORK=$WORK; PATH=$WORK/stub:\$PATH
	docker_api() { cp $WORK/good.tar \"\$3\"; }
	export_container c1 $WORK/ok && [ -s $WORK/ok/etc/os-release ] && [ ! -e $WORK/export.tar ]"
check "export_container fails on a truncated export" 1 unpack cut.tar
check "export_container removes the export file" 1 test -e "$WORK/export.tar"
check "export_container fails when tar exits 2, even with etc/ unpacked" 1 unpack good.tar "$WORK/bin"
check "the failed tar left etc/ behind" 0 test -d "$WORK/root/etc"
check "the tar error is kept" 0 grep -q "tar exit 2: .*Function not implemented" "$WORK/export.err"
check "export_container fails when the export fails" 1 unpack none
check "the export error is kept" 0 grep -q "curl: (22)" "$WORK/export.err"
check "export_container fails without etc or usr" 1 unpack noetc.tar
if ! command -v jq >/dev/null 2>&1; then
	cat >"$WORK/bin/docker" <<EOT
#!/bin/sh
[ "\$1 \$2" = "export -o" ] && cp "$WORK/\$EXPORT" "\$3"
EOT
	chmod +x "$WORK/bin/docker"
	rm -f "$WORK/bin/tar"
	check "export_container over the docker CLI unpacks a valid export" 0 env EXPORT=good.tar PATH="$WORK/bin:$PATH" sh -c "WORK=$WORK; $(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
export_container c1 $WORK/cli && [ -s $WORK/cli/etc/os-release ]"
	check "export_container over the docker CLI fails on a truncated export" 1 env EXPORT=cut.tar PATH="$WORK/bin:$PATH" sh -c "WORK=$WORK; $(sed -n '/^export_container()/,/^}/p' agent/labwarden-agent.sh)
export_container c1 $WORK/cli2"
fi
rm -rf "$WORK"

# Upload spool lifecycle: transient failure keeps spooled pairs, permanent HTTP
# rejection drops the bad pair and keeps flushing newer ones, and spool() bounds
# the queue to 20 pairs without leaving orphan .query files behind.
eval "$(sed -n '/^upload()/,/^}/p; /^rejected()/,/^}/p; /^flush_spool()/,/^}/p; /^spool()/,/^}/p' agent/labwarden-agent.sh)"
WORK=$(mktemp -d)
LABWARDEN_SPOOL="$WORK/spool"
: >"$WORK/events"
log() { printf '%s %s\n' "$1" "$2" >>"$WORK/log"; }
event() { printf '%s %s\n' "$1" "$2" >>"$WORK/events"; }
api() {
	_path=$1 _body_file=$3
	shift 3
	_out=""
	while [ $# -gt 0 ]; do
		if [ "$1" = "-o" ]; then _out=$2; shift 2; continue; fi
		shift
	done
	case "$_path" in
	*code=503*)
		[ -n "$_out" ] && printf 'busy' >"$_out"
		printf 503
		return 22 ;;
	*code=413*)
		[ -n "$_out" ] && printf 'too large' >"$_out"
		printf 413
		return 22 ;;
	*code=202*)
		[ -n "$_out" ] && printf '{"ok":true}' >"$_out"
		printf 202
		return 0 ;;
	*)
		printf 000
		return 7 ;;
	esac
}
printf 'gz' >"$WORK/sample.sbom.gz"
check "upload returns 1 on transient 503" 0 sh -c "WORK=$WORK; $(sed -n '/^upload()/,/^}/p' agent/labwarden-agent.sh)
	api() { printf 503; return 22; }
	upload '$WORK/sample.sbom.gz' 'q=1'; [ \$? -eq 1 ]"
check "upload returns 2 on permanent 413 rejection" 0 sh -c "WORK=$WORK; $(sed -n '/^upload()/,/^}/p' agent/labwarden-agent.sh)
	api() { printf 413; return 22; }
	upload '$WORK/sample.sbom.gz' 'q=1'; [ \$? -eq 2 ]"
spool "$WORK/sample.sbom.gz" "target=retry&code=503"
check "spool creates 0700 directory with paired files" 0 eval '
	[ "$(ls -ld "$LABWARDEN_SPOOL" | cut -c1-10)" = "drwx------" ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 1 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 1 ]'
check "flush_spool keeps files on transient 503" 0 eval '
	flush_spool &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 1 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 1 ]'
rm -rf "$LABWARDEN_SPOOL" && mkdir -p "$LABWARDEN_SPOOL"
printf 'bad' >"$LABWARDEN_SPOOL/01-bad.sbom.gz"
printf 'target=bad&code=413' >"$LABWARDEN_SPOOL/01-bad.query"
printf 'good' >"$LABWARDEN_SPOOL/02-good.sbom.gz"
printf 'target=good&code=202' >"$LABWARDEN_SPOOL/02-good.query"
check "flush_spool drops rejected 413 item and continues to upload newer item" 0 eval '
	flush_spool &&
	[ ! -e "$LABWARDEN_SPOOL/01-bad.sbom.gz" ] && [ ! -e "$LABWARDEN_SPOOL/01-bad.query" ] &&
	[ ! -e "$LABWARDEN_SPOOL/02-good.sbom.gz" ] && [ ! -e "$LABWARDEN_SPOOL/02-good.query" ]'
check "flush_spool records rejection reason and uploaded event" 0 eval '
	grep -q "^error dashboard rejected spooled SBOM 01-bad.sbom.gz (HTTP 413: too large); dropped it$" "$WORK/events" &&
	grep -q "^info uploaded spooled SBOM 02-good.sbom.gz$" "$WORK/events"'
rm -rf "$LABWARDEN_SPOOL" && mkdir -p "$LABWARDEN_SPOOL"
_i=0
while [ "$_i" -lt 22 ]; do
	_i=$((_i + 1))
	spool "$WORK/sample.sbom.gz" "n=$_i"
done
check "spool bounds queue to 20 paired files without orphan queries" 0 eval '
	[ "$(find "$LABWARDEN_SPOOL" -name "*.sbom.gz" | wc -l)" -eq 20 ] &&
	[ "$(find "$LABWARDEN_SPOOL" -name "*.query" | wc -l)" -eq 20 ]'
rm -rf "$WORK"

# Docker agent entrypoint: drops the legacy pre-2.0 grype-db, clears only its
# own TMPDIR, keeps looping across agent failures, and exits 0 on SIGTERM.
EP=$(mktemp -d)
mkdir -p /usr/local/bin /var/lib/labwarden/grype-db /var/lib/labwarden/tmp "$EP/other-tmp"
printf 'old' >/var/lib/labwarden/grype-db/legacy
printf 'leftover' >/var/lib/labwarden/tmp/stale
printf 'keep' >"$EP/other-tmp/keep"
: >"$EP/runs"
cat > /usr/local/bin/labwarden-agent <<EOT
#!/bin/sh
echo run >>"$EP/runs"
n=\$(wc -l <"$EP/runs")
[ "\$n" -eq 1 ] && exit 1
exit 0
EOT
chmod +x /usr/local/bin/labwarden-agent
LABWARDEN_INTERVAL=1 TMPDIR=/var/lib/labwarden/tmp sh agent/docker/entrypoint.sh >"$EP/out" 2>&1 &
ep_pid=$!
_wait=0
while [ "$(wc -l <"$EP/runs")" -lt 2 ] && [ "$_wait" -lt 50 ]; do
	sleep 0.1 2>/dev/null || sleep 1
	_wait=$((_wait + 1))
done
kill -TERM "$ep_pid" 2>/dev/null || true
wait "$ep_pid"
ep_rc=$?
check "entrypoint removes legacy grype-db directory" 1 test -d /var/lib/labwarden/grype-db
check "entrypoint clears its own TMPDIR and recreates it 0700" 0 eval '
	[ ! -e /var/lib/labwarden/tmp/stale ] &&
	[ -d /var/lib/labwarden/tmp ] &&
	[ "$(ls -ld /var/lib/labwarden/tmp | cut -c1-10)" = "drwx------" ]'
check "entrypoint keeps looping after a failing agent run" 0 test "$(wc -l <"$EP/runs")" -ge 2
check "entrypoint exits 0 on SIGTERM" 0 test "$ep_rc" -eq 0
: >"$EP/runs"
LABWARDEN_INTERVAL=60 TMPDIR="$EP/other-tmp" sh agent/docker/entrypoint.sh >/dev/null 2>&1 &
ep_pid2=$!
_wait=0
while [ "$(wc -l <"$EP/runs")" -lt 1 ] && [ "$_wait" -lt 50 ]; do
	sleep 0.1 2>/dev/null || sleep 1
	_wait=$((_wait + 1))
done
kill -TERM "$ep_pid2" 2>/dev/null || true
wait "$ep_pid2" || true
check "entrypoint does not clear a TMPDIR outside /var/lib/labwarden/tmp" 0 test -f "$EP/other-tmp/keep"
rm -rf "$EP" /usr/local/bin/labwarden-agent /var/lib/labwarden

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed" && exit 1; }
