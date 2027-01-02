# Emergency stop

## Duty card

Press when gateway activity needs to stop immediately. Set `$gateway`, `$installation` and `$stopKey` to the enrolled installation and operator key.

`node connector/stop.mjs press $gateway $installation all - $stopKey`

Look for a signed entry with `entry.status` equal to `stopped`. If the response is pending, check status with the returned generation. Already-dispatched calls can complete, and calls made directly to tools need separate controls. Contact two distinct enrolled lift holders. Use fresh job cards after lifting.

Use a separate local installation. Commands below run in Windows PowerShell 5.1 from the checkout with Node 22.19+. The checked-in policy artifacts are sufficient for the trial. OPA is needed when rebuilding policy artifacts. Start with empty storage when replacing an older test installation.

## Local setup

```powershell
npm.cmd ci
$homePath = Join-Path ([IO.Path]::GetTempPath()) ("boundary-stop-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $homePath | Out-Null
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$section = [Security.AccessControl.AccessControlSections]::Access
$acl = [IO.Directory]::GetAccessControl($homePath, $section)
$acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$($sid.Value))", $section)
[IO.Directory]::SetAccessControl($homePath, $acl)
$utf8 = [Text.UTF8Encoding]::new($false)
function Save-Text($path, $lines) { [IO.File]::WriteAllText($path, ($lines -join "`n") + "`n", $utf8) }

$stopDir = Join-Path $homePath 'operator-stop'
$aDir = Join-Path $homePath 'operator-a'
$bDir = Join-Path $homePath 'operator-b'
$registry = @{}
foreach ($line in @(
    (node connector/stop.mjs setup $stopDir operator-stop person-stop stop 'job,agent,solution,all' | Out-String),
    (node connector/stop.mjs setup $aDir operator-a person-a lift 'job,agent,solution,all' | Out-String),
    (node connector/stop.mjs setup $bDir operator-b person-b lift 'job,agent,solution,all' | Out-String)
)) {
    foreach ($key in ($line | ConvertFrom-Json).PSObject.Properties) { $registry[$key.Name] = $key.Value }
}
$gatewayJwk = 'console.log(JSON.stringify(require("node:crypto").generateKeyPairSync("ed25519").privateKey.export({format:"jwk"})))' | node
$agentDir = Join-Path $homePath 'agent'
$agentPublic = node connector/owner.mjs setup $agentDir http://127.0.0.1:8787/mcp agent:run-l3 local-agent | Out-String | ConvertFrom-Json
$agentRegistry = @{ 'agent:run-l3' = @($agentPublic) }
$ownerBootstrap = [guid]::NewGuid().ToString()
$ownerExport = [guid]::NewGuid().ToString()
$exportRegistry = @{ 'role:run-lead-apac' = $ownerExport }
$owner = @{ role='role:run-lead-apac'; bootstrap_key=$ownerBootstrap; export_key=$ownerExport
    sources=@('mcp:self'); endpoints=@('primary'); egress_tier='II'; autonomy_tier='T3' }
Save-Text (Join-Path $homePath 'owner.json') ($owner | ConvertTo-Json -Depth 6)
$bindings = @(
    "BOUNDARY_STOP_ENABLED='true'"
    "BOUNDARY_STOP_INSTALLATION='local-stop'"
    'BOUNDARY_STOP_SOLUTIONS=''{"agent:run-l3":"example-solution"}'''
    ("BOUNDARY_STOP_KEYS='" + ($registry | ConvertTo-Json -Depth 8 -Compress) + "'")
    "GATEWAY_ED25519_KEY_ID='local-gateway'"
    ("GATEWAY_ED25519_PRIVATE_JWK='" + $gatewayJwk + "'")
    ("AGENT_KEY_REGISTRY='" + ($agentRegistry | ConvertTo-Json -Depth 8 -Compress) + "'")
    ("INTENT_ENVELOPE_BOOTSTRAP_KEY='" + $ownerBootstrap + "'")
    ("BOUNDARY_OWNER_EXPORT_KEYS='" + ($exportRegistry | ConvertTo-Json -Compress) + "'")
    ("BOUNDARY_SUBJECT_KEY='" + [guid]::NewGuid().ToString() + "'")
    "BOUNDARY_APPROVER_KEYS='{}'"
    "UPSTREAM_MCP_URL='http://127.0.0.1:8790/mcp'"
)
Save-Text (Join-Path $homePath 'bindings.env') $bindings
$worker = (Resolve-Path src/worker.js).Path.Replace('\','/')
$config = @"
name = "gateway-stop-local"
main = "$worker"
compatibility_date = "2026-07-08"
workers_dev = false
[[durable_objects.bindings]]
name = "INTENT_SESSIONS"
class_name = "IntentSession"
[[durable_objects.bindings]]
name = "INTENT_SUBJECTS"
class_name = "IntentSubject"
[[durable_objects.bindings]]
name = "BOUNDARY_STOP"
class_name = "StopCoordinator"
[[migrations]]
tag = "local-v1"
new_sqlite_classes = ["IntentSession", "IntentSubject", "StopCoordinator"]
"@
Save-Text (Join-Path $homePath 'stop.toml') $config
Write-Host $homePath
npm.cmd exec -- wrangler dev --local --port 8787 --config "$homePath\stop.toml" --env-file "$homePath\bindings.env" --persist-to "$homePath\state"
```

Keep the local worker running. In a second PowerShell 5.1 terminal in the checkout, set `$homePath` to the printed setup directory and define `$utf8` and `Save-Text` as above. For an end-to-end call, point `UPSTREAM_MCP_URL` at a local MCP tool fixture. The stop and lift commands work without an upstream. The three operator keys above are disposable test keys. For real operation, each named person generates and keeps their own key and shares only the public registry entry. Never reuse a gateway, agent, or approval key for stop control. An operator key file has `key_id`, `purpose` and `private_jwk`. Use an owner-only key directory outside both the checkout and its parent directory. Leave the bindings file outside the repository.

## Press, check, and lift

```powershell
$gateway = 'http://127.0.0.1:8787/mcp'
$installation = 'local-stop'
$stopKey = Join-Path $homePath 'operator-stop\operator.json'
node connector/stop.mjs press $gateway $installation all - $stopKey
node connector/stop.mjs list $gateway $installation $stopKey
# Use generation from the list, or from .entry.generation on confirmation.
$generation = '<generation UUID>'
node connector/stop.mjs status $gateway $installation all - $generation $stopKey
$lift = Join-Path $homePath 'lift.json'
$a = Join-Path $homePath 'first.json'
$b = Join-Path $homePath 'second.json'
Save-Text $lift (node connector/stop.mjs prepare-lift $installation all - $generation)
Save-Text $a (node connector/stop.mjs sign $lift (Join-Path $homePath 'operator-a\operator.json'))
Save-Text $b (node connector/stop.mjs sign $lift (Join-Path $homePath 'operator-b\operator.json'))
node connector/stop.mjs lift $gateway $lift $a $b
```

Start a fresh installation with an all-stop and two distinct lift signers. Use `job` with the session UUID, `agent` with the configured policy identity, or `solution` with its configured ID. Use `-` for `all`. IDs start with an ASCII letter or digit and contain up to 96 characters. The remaining characters can be ASCII letters, digits, colons, underscores or hyphens. A pending response has `.generation`; confirmation has a signed `.entry` and `.entry.generation`. One press starts autonomous completion. Status and list are read-only. The list shows permitted reaches, generations, closure counts and a boolean `confirmed`. A row with `hidden_wider_stop: true` is covered by a wider active stop outside your list permissions. Each installation allows up to 16 active preemptive job stops throughout normal operation. A stop placed before a job exists consumes one slot while it is active. Lift the stop to free that slot.

Use synchronized clocks and submit both lift signatures promptly. The gateway accepts statement timestamps within 60 seconds of its clock. A lift warns if a wider stop remains. Use fresh job cards to resume work. Existing jobs prevent an agent from changing solution until closed or expired. Bootstrap rejects prior runtime state if the readiness marker is absent. Losing the coordinator state fails closed. Owner-authenticated exports remain available, including signed stop metadata. Reconcile any uncertain tickets and already-dispatched actions with the target before retrying. The signed approval count covers waiting and unused approvals, including a reserved approval when its call is confirmed unsent. If the outcome record cannot be written, the outcome is unknown. Check the target before retrying. The stop closes pending deferred work with the job. The signed confirmation counts closed jobs and approvals, and reports uncertain tickets.

## Try one call before and after

Use a disposable local MCP fixture on port 8790 that records requests and returns a JSON-RPC success with text content for `triage-alert`. Start the local worker as above. Complete the first all-stop and lift to initialize the installation before opening the trial job.

```text
$card = Join-Path $homePath 'trial-card.json'
$task = @{ task_ref='stop-trial'; allowed_tools=@('triage-alert'); action_limit=2
    expiry=[DateTime]::UtcNow.AddMinutes(10).ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
Save-Text $card ($task | ConvertTo-Json)
node connector/owner.mjs open (Join-Path $homePath 'agent\agent.json') (Join-Path $homePath 'owner.json') $card
$session = Join-Path $homePath 'agent\session.json'
function Invoke-Trial {
@"
import { readFile } from 'node:fs/promises';
import { gatewayClient } from './connector/http.mjs';
const session = JSON.parse(await readFile(process.argv[2], 'utf8'));
const name = 'triage-alert';
console.log(JSON.stringify(await gatewayClient(session)('tools/call',
  { name, arguments: {} }, { action: { type: 'invoke', capability: name, payload: {} } })));
"@ | node --input-type=module - $session
}
Invoke-Trial
node connector/stop.mjs press $gateway $installation all - $stopKey
# Wait for signed confirmation using status if the press is pending.
Invoke-Trial
```

The first call should succeed and appear once in the fixture. The second should report `gateway_unavailable`. The fixture should still have one tool call.

## Remove the trial folder

Stop the local worker and the fixture. Use the exact trial path printed by setup. Verify that its parent is your temporary directory and its name starts with `boundary-stop-` followed by the generated UUID. Review that path before removing it.

```text
$trial = (Resolve-Path -LiteralPath $homePath).Path
$tempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
if ((Split-Path -Parent $trial) -ne $tempRoot.TrimEnd([char]92) -or
    (Split-Path -Leaf $trial) -notmatch '^boundary-stop-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') {
    throw 'Expected the disposable boundary-stop trial directory.'
}
Remove-Item -LiteralPath $trial -Recurse
```
