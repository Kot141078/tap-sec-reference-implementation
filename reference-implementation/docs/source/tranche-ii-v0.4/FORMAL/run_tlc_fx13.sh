#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JAR="${TLA2TOOLS_JAR:-${1:-$HERE/tla2tools-v1.7.4.jar}}"
EXPECTED_SHA1="bee4a54f3ee3d4afc347c3240ec2d9e93b075104"
RESULT="$HERE/tlc_run_results.json"
SAFE_LOG="$HERE/tlc_safe.log"
UNSAFE_LOG="$HERE/tlc_unsafe.log"

fail_json() {
  local status="$1"; shift
  python - "$RESULT" "$status" "$*" <<'PY'
import json,sys
from datetime import datetime,timezone
path,status,message=sys.argv[1:4]
open(path,'w',encoding='utf-8').write(json.dumps({
  'status':status,'attempted_at':datetime.now(timezone.utc).isoformat(),
  'message':message,'safe_profile':None,'unsafe_profile':None
},ensure_ascii=False,indent=2)+'\n')
PY
}

if ! command -v java >/dev/null 2>&1; then
  fail_json "BLOCKED_JAVA_MISSING" "Java 11+ is required by the official TLA+ tools."
  exit 2
fi
if [[ ! -f "$JAR" ]]; then
  fail_json "BLOCKED_MISSING_TOOL_BINARY" "Pinned tla2tools.jar is absent. Set TLA2TOOLS_JAR or pass the jar path."
  exit 3
fi
ACTUAL_SHA1="$(sha1sum "$JAR" | awk '{print $1}')"
if [[ "$ACTUAL_SHA1" != "$EXPECTED_SHA1" && "${ALLOW_UNPINNED_TLC:-0}" != "1" ]]; then
  fail_json "BLOCKED_CHECKSUM_MISMATCH" "Expected SHA1 $EXPECTED_SHA1 but found $ACTUAL_SHA1."
  exit 4
fi

cd "$HERE"
set +e
java -XX:+UseParallelGC -jar "$JAR" -cleanup -config FX13_Safe.cfg FX13_FamiliarReplay.tla >"$SAFE_LOG" 2>&1
SAFE_RC=$?
java -XX:+UseParallelGC -jar "$JAR" -cleanup -config FX13_Unsafe.cfg FX13_FamiliarReplay.tla >"$UNSAFE_LOG" 2>&1
UNSAFE_RC=$?
set -e

SAFE_STATUS="FAIL"
[[ "$SAFE_RC" -eq 0 ]] && SAFE_STATUS="PASS"
UNSAFE_STATUS="FAIL"
if [[ "$UNSAFE_RC" -ne 0 ]] && grep -Eq 'NoContinuityByResemblance|ReadmissionSeparated' "$UNSAFE_LOG"; then
  UNSAFE_STATUS="EXPECTED_COUNTEREXAMPLE"
fi

python - "$RESULT" "$SAFE_STATUS" "$UNSAFE_STATUS" "$SAFE_RC" "$UNSAFE_RC" "$ACTUAL_SHA1" <<'PY'
import json,sys
from datetime import datetime,timezone
path,safe,unsafe,safe_rc,unsafe_rc,sha1=sys.argv[1:]
status='PASS' if safe=='PASS' and unsafe=='EXPECTED_COUNTEREXAMPLE' else 'FAIL'
result={
 'status':status,'attempted_at':datetime.now(timezone.utc).isoformat(),
 'tool':{'name':'TLC','pinned_release':'v1.7.4','tla2tools_sha1':sha1},
 'safe_profile':{'status':safe,'return_code':int(safe_rc),'log':'FORMAL/tlc_safe.log'},
 'unsafe_profile':{'status':unsafe,'return_code':int(unsafe_rc),'log':'FORMAL/tlc_unsafe.log'},
 'claim_limit':'Bounded TLC model check of FX-13 only; not a proof of the entire TAP architecture.'
}
open(path,'w',encoding='utf-8').write(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(result,ensure_ascii=False,indent=2))
PY

[[ "$SAFE_STATUS" == "PASS" && "$UNSAFE_STATUS" == "EXPECTED_COUNTEREXAMPLE" ]]
