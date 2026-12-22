//! Literal-JSON tests of the wire protocol. Round trips alone prove little, so every message is
//! checked against exact text, and strictness is checked by corrupting every object of every
//! document. Strict objects and the lenient frozen bodies are checked separately.

mod common;
/// The framing module and the functions that encode raw frames are private to the crate. This
/// compiles the same source files as the crate, so it tests the real code. (Their own unit tests
/// also run here.)
#[path = "../src/frame.rs"]
#[allow(dead_code)]
mod frame;
#[path = "../src/proto.rs"]
// clippy skips the exported types of a library for that lint, but here they aren't exported.
#[allow(dead_code, clippy::enum_variant_names)]
mod proto;

use common::*;
use frame::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use proto::*;

/// Fill the placeholders of a template.
fn t(template: &str) -> String {
    template
        .replace("<REQ>", REQ)
        .replace("<INST>", INST)
        .replace("<BRIDGE>", BRIDGE)
        .replace("<SESS>", SESS)
        .replace("<PAIR>", PAIR)
        .replace("<DEV_LOW>", DEV_LOW)
        .replace("<DEV>", DEV)
        .replace("<FP>", FP)
        .replace("<SAS>", SAS_MARK)
        .replace("<TOKEN>", TOKEN_MARK)
}

fn req_doc(cmd: &str) -> String {
    t(&format!(
        r#"{{"id":"<REQ>","instanceId":"<INST>","cmd":{cmd}}}"#
    ))
}

fn resp_doc(result: &str) -> String {
    t(&format!(
        r#"{{"id":"<REQ>","instanceId":"<INST>","seq":42,"result":{result}}}"#
    ))
}

fn ok_doc(ok: &str) -> String {
    resp_doc(&format!(r#"{{"ok":{ok}}}"#))
}

fn done_doc(outcome: &str) -> String {
    ok_doc(&t(&format!(
        r#"{{"operationDone":{{"operationId":"<REQ>","outcome":{outcome},"storeError":"none"}}}}"#
    )))
}

// ---- the corpus ---------------------------------------------------------------------------

const FIRST_FRAMES: &[(&str, &str)] = &[
    (
        "hello",
        r#"{"hello":{"magic":"agettalk-admin","protocol":1,"client":"gui","clientVersion":"0.1.0"}}"#,
    ),
    (
        "lockNow",
        r#"{"lockNow":{"magic":"agettalk-admin","requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}"#,
    ),
    (
        "stopGracefully",
        r#"{"stopGracefully":{"magic":"agettalk-admin","requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}}"#,
    ),
];

const FIRST_REPLIES: &[(&str, &str)] = &[
    (
        "helloOk",
        r#"{"helloOk":{"protocol":1,"daemonVersion":"0.1.0","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","bridgeId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","seq":12}}"#,
    ),
    (
        "helloMismatch",
        r#"{"helloMismatch":{"supported":[1],"daemonVersion":"0.1.0","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}}"#,
    ),
    (
        "lockApplied",
        r#"{"lockApplied":{"requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","seq":13,"lockEpoch":4,"connectionsCut":2,"persistence":"pending"}}"#,
    ),
    (
        "stopAccepted",
        r#"{"stopAccepted":{"requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","seq":14}}"#,
    ),
    ("refused", r#"{"refused":{"code":"invalidFrame"}}"#),
];

fn commands() -> Vec<(&'static str, String)> {
    vec![
        ("snapshot", t(r#"{"snapshot":{}}"#)),
        (
            "devicesList",
            t(r#"{"devicesList":{"after":null,"limit":50}}"#),
        ),
        (
            "devicesList",
            t(r#"{"devicesList":{"after":"<DEV>","limit":1}}"#),
        ),
        ("auditList", t(r#"{"auditList":{"limit":100}}"#)),
        (
            "operationGet",
            t(r#"{"operationGet":{"operationId":"<REQ>"}}"#),
        ),
        ("pairingStart", t(r#"{"pairingStart":{}}"#)),
        ("pairingQr", t(r#"{"pairingQr":{"sessionId":"<SESS>"}}"#)),
        (
            "pairingCancel",
            t(r#"{"pairingCancel":{"sessionId":"<SESS>"}}"#),
        ),
        (
            "pairingApprove",
            t(
                r#"{"pairingApprove":{"shown":{"sessionId":"<SESS>","pairingId":"<PAIR>","sas":"<SAS>","deviceSpkiFingerprint":"<FP>","deviceName":"Pixel","platform":"android"}}}"#,
            ),
        ),
        (
            "pairingReject",
            t(r#"{"pairingReject":{"sessionId":"<SESS>","pairingId":"<PAIR>"}}"#),
        ),
        (
            "deviceRevoke",
            t(r#"{"deviceRevoke":{"deviceId":"<DEV>"}}"#),
        ),
        ("emergencyLock", t(r#"{"emergencyLock":{}}"#)),
        (
            "emergencyUnlock",
            t(r#"{"emergencyUnlock":{"expectedLockEpoch":4}}"#),
        ),
        ("shutdown", t(r#"{"shutdown":{}}"#)),
        (
            "shutdownForce",
            t(
                r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
            ),
        ),
        ("shutdownAbandon", t(ABANDON)),
        (
            "shutdownAbandon",
            t(r#"{"shutdownAbandon":{"shown":null}}"#),
        ),
        (
            "profilesList",
            t(r#"{"profilesList":{"after":null,"limit":20}}"#),
        ),
        (
            "profileCreate",
            t(
                r#"{"profileCreate":{"kind":"db","envLabel":"prod","user":"ro","host":"db.example","port":3306,"database":"shop","dialect":"postgres","authMethod":"password","keyId":null,"readOnly":true,"tunnel":{"user":"jump","host":"10.0.0.1","port":22,"authMethod":"key","keyId":"key-0123456789abcdef0123456789abcdef"},"logs":[],"tlsAnchor":{"path":{"path":"D:\\keys\\ca.der"}},"tlsServerName":"db.lan","channelBinding":"ifOffered"}}"#,
            ),
        ),
        (
            "profileUpdate",
            t(
                r#"{"profileUpdate":{"profileId":"prof-0123456789abcdef0123456789abcdef","spec":{"kind":"ssh","envLabel":"dev","user":"support","host":"host.example","port":22,"database":null,"dialect":null,"authMethod":"keyboard-interactive","keyId":null,"readOnly":false,"tunnel":null,"logs":["/var/log/app.log"],"tlsAnchor":{"keep":{}},"tlsServerName":null,"channelBinding":null}}}"#,
            ),
        ),
        (
            "profileDisable",
            t(r#"{"profileDisable":{"profileId":"prof-0123456789abcdef0123456789abcdef"}}"#),
        ),
        ("sshKeysList", t(r#"{"sshKeysList":{}}"#)),
        (
            "sshKeyImport",
            t(r#"{"sshKeyImport":{"name":"ops key","path":"D:\\keys\\id_ed25519"}}"#),
        ),
        (
            "sshKeyRemove",
            t(r#"{"sshKeyRemove":{"keyId":"key-0123456789abcdef0123456789abcdef"}}"#),
        ),
        ("hostKeysList", t(r#"{"hostKeysList":{}}"#)),
        (
            "hostKeyApprove",
            t(
                r#"{"hostKeyApprove":{"host":"host.example","port":22,"fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}}"#,
            ),
        ),
        (
            "hostKeyForget",
            t(r#"{"hostKeyForget":{"host":"host.example","port":22}}"#),
        ),
        ("approvalKeysList", t(r#"{"approvalKeysList":{}}"#)),
        (
            "approvalKeyApprove",
            t(
                r#"{"approvalKeyApprove":{"deviceId":"<DEV>","keyFingerprint":"<FP>","code":"<SAS>"}}"#,
            ),
        ),
        (
            "approvalKeyRevoke",
            t(r#"{"approvalKeyRevoke":{"deviceId":"<DEV>","keyFingerprint":"<FP>"}}"#),
        ),
        ("roomsList", t(r#"{"roomsList":{}}"#)),
        (
            "roomRemove",
            t(r#"{"roomRemove":{"roomId":"room-0123456789abcdef0123456789abcdef"}}"#),
        ),
        ("networkGet", t(r#"{"networkGet":{}}"#)),
        (
            "networkSet",
            t(
                r#"{"networkSet":{"serverName":"Home PC","lanAccess":true,"lanAddress":"192.168.0.10","servicePort":18443,"pairingPort":18444,"externalAccess":true,"externalHost":"home.example.net"}}"#,
            ),
        ),
        (
            "devicePermissionSet",
            t(
                r#"{"devicePermissionSet":{"deviceId":"<DEV>","permission":"room.create","granted":true}}"#,
            ),
        ),
        (
            "execProfilesList",
            t(r#"{"execProfilesList":{"after":null,"limit":8}}"#),
        ),
        (
            "execProfileCreate",
            format!(r#"{{"execProfileCreate":{{"spec":{EXEC_SPEC},"confirm":null}}}}"#),
        ),
        (
            "execProfileUpdate",
            format!(
                r#"{{"execProfileUpdate":{{"profileId":"{EXEC_ID}","spec":{EXEC_SPEC},"confirm":{EXEC_CONFIRM}}}}}"#
            ),
        ),
        (
            "execProfileReapprove",
            format!(
                r#"{{"execProfileReapprove":{{"profileId":"{EXEC_ID}","confirm":{EXEC_CONFIRM}}}}}"#
            ),
        ),
        (
            "execProfileDisable",
            format!(r#"{{"execProfileDisable":{{"profileId":"{EXEC_ID}"}}}}"#),
        ),
        (
            "execProfileCwdLabelsSet",
            format!(
                r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":["앱",""],"expectedDigest":"{EXEC_DIGEST}"}}}}"#
            ),
        ),
    ]
}

const EXEC_ID: &str = "exec-0123456789abcdef0123456789abcdef";
/// The `digest` of [`EXEC_VIEW`]: what a label change expects.
const EXEC_DIGEST: &str = "sha256:abababababababababababababababababababababababababababababababab";
/// What the owner types for an execution profile: no hash, size or file ID.
const EXEC_SPEC: &str = r#"{"name":"Claude","path":"D:\\tools\\claude.exe","shell":false,"entryFiles":[],"args":["--verbose",""],"resumeArgs":["--continue"],"cwdChoices":["D:\\work\\app","D:\\work\\lib"],"envSet":[{"name":"LANG","value":"ko_KR.UTF-8"}],"envPass":["ANTHROPIC_API_KEY"],"approval":{"signAllow":true,"detectors":"basic","interactionTtlSec":300},"readiness":"userConfirm","ptyDefault":{"rows":40,"cols":100}}"#;
const EXEC_CONFIRM: &str = r#"{"word":"재승인","review":"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}"#;
const EXEC_VIEW: &str = r#"{"profileId":"exec-0123456789abcdef0123456789abcdef","name":"Claude","class":"cli","requestedPath":"D:\\tools\\claude.exe","canonicalPath":"\\\\?\\D:\\tools\\claude.exe","fileSha256Prefix":"0123456789ab","fileSize":1234,"state":"needsReapproval","reapprovalReasons":["fileHash","storedRecord"],"partialCheck":false,"entryFiles":[],"args":["--verbose"],"resumeArgs":null,"cwdChoices":["\\\\?\\D:\\work\\app"],"cwdLabels":["앱"],"envSet":[{"name":"LANG","value":"ko_KR.UTF-8"}],"envPass":["ANTHROPIC_API_KEY"],"access":"workdir","approval":{"signAllow":true,"detectors":"basic","interactionTtlSec":300},"readiness":"userConfirm","ptyDefault":{"rows":40,"cols":100},"digest":"sha256:abababababababababababababababababababababababababababababababab"}"#;
const EXEC_REVIEW: &str = r#"{"action":"update","profileId":"exec-0123456789abcdef0123456789abcdef","name":"Claude","class":"shell","partialCheck":false,"requestedPath":"D:\\tools\\claude.exe","canonicalPath":"\\\\?\\D:\\tools\\claude.exe","fileSha256":"sha256:0000000000000000000000000000000000000000000000000000000000000000","fileSize":1234,"oldCanonicalPath":"\\\\?\\D:\\tools\\claude.exe","oldFileSha256":"sha256:abababababababababababababababababababababababababababababababab","cwdChoices":["\\\\?\\D:\\work\\app"],"entryFiles":[{"path":"\\\\?\\D:\\tools\\cli.js","sha256Prefix":"abcdef012345"}],"args":["--verbose"],"resumeArgs":null,"envSet":[{"name":"LANG","value":"ko_KR.UTF-8"}],"envPass":["ANTHROPIC_API_KEY"],"approval":{"signAllow":true,"detectors":"basic","interactionTtlSec":300},"readiness":"userConfirm","ptyDefault":{"rows":40,"cols":100},"truncated":false,"loosenings":["classChanged","fileChanged"],"reapprovalReasons":[],"word":"셸 실행","review":"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}"#;

/// A `shutdownAbandon` of a closing state whose store doesn't close.
const ABANDON: &str = r#"{"shutdownAbandon":{"shown":{"lifecycle":"closing","exitBlockers":["shutdownFailed","storeUnsettled"],"unsavedRevision":6,"uncertain":true,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":1},"shutdownFailed":true}}}"#;

/// The `adminChannel` of a state reply with no known problem.
const ADMIN_CHANNEL: &str = r#"{"problem":"none","restartAdvised":false,"lostInstances":0}"#;

/// [`ADMIN_CHANNEL`] as a value.
const NO_PROBLEM: AdminChannel = AdminChannel {
    problem: AdminChannelProblem::None,
    ..AdminChannel::NOT_CONFIRMED
};

/// Also inside [`SNAPSHOT`].
const UNSAVED: &str = r#"{"revision":6,"count":2,"savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":{"counts":{"locks":1,"revocations":1,"count":2,"pending":1,"notSaved":1,"unknown":0},"items":[{"kind":"lock","deviceId":null,"state":"pending"},{"kind":"revocation","deviceId":"<DEV>","state":"notSaved"}],"itemsOmitted":0,"runningOperations":[{"kind":"lockSave","count":1}]},"observed":{"oldestOperationMs":71000,"oldestReadMs":null,"exitBlockers":["operationsRunning","unsaved"],"stuckAfterMs":null}}"#;

const SNAPSHOT: &str = r#"{"lifecycle":"running","mode":"normal","serverName":"거실 PC","serviceAddr":"127.0.0.1:18443","serverKeyFingerprint":"<FP>","serverCert":null,"firstRun":false,"emergency":{"locked":true,"lockEpoch":4,"lockNumber":"1","persistence":"pending"},"pairing":{"sessionId":"<SESS>","phase":"pending","remainingMs":71000,"request":{"pairingId":"<PAIR>","deviceName":"Pixel","platform":"android","deviceSpkiFingerprint":"<FP>","sas":"<SAS>"}},"deviceCount":2,"connectedDeviceCount":1,"devicesRevision":9,"unsaved":{"revision":6,"count":2,"savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":{"counts":{"locks":1,"revocations":1,"count":2,"pending":1,"notSaved":1,"unknown":0},"items":[{"kind":"lock","deviceId":null,"state":"pending"},{"kind":"revocation","deviceId":"<DEV>","state":"notSaved"}],"itemsOmitted":0,"runningOperations":[{"kind":"lockSave","count":1}]},"observed":{"oldestOperationMs":71000,"oldestReadMs":null,"exitBlockers":["operationsRunning","unsaved"],"stuckAfterMs":null}},"adminChannel":{"problem":"none","restartAdvised":false,"lostInstances":0}}"#;

const DEVICE: &str = r#"{"deviceId":"<DEV>","name":"Pixel","platform":"android","serial":"0a1b2c","deviceSpkiFingerprint":"<FP>","registeredAt":1700000000,"expiresAt":1800000000,"revocation":{"notRevoked":{}},"permissions":["room.approve","room.read","room.write"],"permissionsOmitted":0,"connectionCount":1,"connectionCountIsMinimum":false,"hidden":{"count":0,"anyActive":false,"anyUnsaved":false},"lastSeen":{"at":{"at":1700000100}}}"#;

fn ok_results() -> Vec<(&'static str, String)> {
    vec![
        ("accepted", t(r#"{"accepted":{"operationId":"<REQ>"}}"#)),
        ("snapshot", t(&format!(r#"{{"snapshot":{SNAPSHOT}}}"#))),
        (
            "snapshot",
            t(
                r#"{"snapshot":{"lifecycle":"closing","mode":"normal","serverName":null,"serviceAddr":null,"serverKeyFingerprint":null,"serverCert":null,"firstRun":true,"emergency":{"locked":false,"lockEpoch":0,"lockNumber":null,"persistence":null},"pairing":null,"deviceCount":0,"connectedDeviceCount":1,"devicesRevision":0,"unsaved":{"revision":0,"count":0,"savingStopped":null,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":null,"observed":null},"adminChannel":{"problem":"none","restartAdvised":false,"lostInstances":0}}}"#,
            ),
        ),
        (
            "snapshotMinimal",
            t(&format!(
                r#"{{"snapshotMinimal":{{"lifecycle":"closedProtectionBehind","emergency":{{"locked":true,"lockEpoch":4,"lockNumber":"1","persistence":"unknown"}},"unsaved":{UNSAVED},"adminChannel":{{"problem":"proven","restartAdvised":true,"lostInstances":2}}}}}}"#
            )),
        ),
        (
            "devices",
            t(&format!(
                r#"{{"devices":{{"devicesRevision":9,"items":[{DEVICE}],"omitted":0,"nextAfter":null}}}}"#
            )),
        ),
        (
            "devices",
            t(
                r#"{"devices":{"devicesRevision":9,"items":[{"deviceId":"<DEV>","name":null,"platform":"windows","serial":null,"deviceSpkiFingerprint":null,"registeredAt":null,"expiresAt":null,"revocation":{"revoked":{"at":null,"save":"pending"}},"permissions":["room.admin"],"permissionsOmitted":2,"connectionCount":3,"connectionCountIsMinimum":true,"hidden":{"count":2,"anyActive":true,"anyUnsaved":true},"lastSeen":{"notRecorded":{}}}],"omitted":3,"nextAfter":null}}"#,
            ),
        ),
        (
            "devices",
            t(&format!(
                r#"{{"devices":{{"devicesRevision":9,"items":[{DEVICE}],"omitted":0,"nextAfter":"<DEV>"}}}}"#
            )),
        ),
        (
            "audit",
            t(
                r#"{"audit":{"entries":[{"seq":7,"at":1700000100,"event":"deviceRevoked","device":{"device":{"deviceId":"<DEV>"}}},{"seq":6,"at":1700000150,"event":"emergencyLocked","device":{"none":{}}},{"seq":5,"at":null,"event":"deviceRenamed","device":{"unrecognized":{}}}],"omitted":1}}"#,
            ),
        ),
        ("audit", t(r#"{"audit":{"entries":[],"omitted":0}}"#)),
        (
            "operationRunning",
            t(r#"{"operationRunning":{"operationId":"<DEV>"}}"#),
        ),
        (
            "operationUnknown",
            t(r#"{"operationUnknown":{"operationId":"<DEV>"}}"#),
        ),
        (
            "pairingQr",
            t(
                r#"{"pairingQr":{"sessionId":"<SESS>","payload":{"v":1,"bridgeId":"<BRIDGE>","serverName":"거실 PC","endpoint":"wss://127.0.0.1:18443/ws","pairingEndpoint":"https://127.0.0.1:18444","serverKeyFingerprint":"<FP>","pairingToken":"<TOKEN>","expiresAt":"2026-12-01T00:02:00Z"}}}"#,
            ),
        ),
        (
            "pairingCancelled",
            t(r#"{"pairingCancelled":{"sessionId":"<SESS>"}}"#),
        ),
        ("pairingRejected", t(r#"{"pairingRejected":{}}"#)),
        (
            "lockApplied",
            t(
                r#"{"lockApplied":{"lockEpoch":4,"lockNumber":"1","connectionsCut":2,"persistence":"pending"}}"#,
            ),
        ),
        (
            "lockApplied",
            t(
                r#"{"lockApplied":{"lockEpoch":4,"lockNumber":"1","connectionsCut":0,"persistence":"notSaved"}}"#,
            ),
        ),
        (
            "revokeApplied",
            t(r#"{"revokeApplied":{"deviceId":"<DEV>","operationId":"<REQ>"}}"#),
        ),
        (
            "shutdown",
            t(&format!(
                r#"{{"shutdown":{{"lifecycle":"closedUnsaved","emergency":{{"locked":true,"lockEpoch":4,"lockNumber":"1","persistence":"pending"}},"unsaved":{UNSAVED},"adminChannel":{{"problem":"uncertain","restartAdvised":false,"lostInstances":0}}}}}}"#
            )),
        ),
        (
            "shutdown",
            t(
                r#"{"shutdown":{"lifecycle":"draining","emergency":{"locked":false,"lockEpoch":4,"lockNumber":"1","persistence":null},"unsaved":{"revision":6,"count":0,"savingStopped":true,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":{"counts":{"locks":0,"revocations":0,"count":0,"pending":0,"notSaved":0,"unknown":0},"items":[],"itemsOmitted":0,"runningOperations":[{"kind":"approval","count":null}]},"observed":{"oldestOperationMs":null,"oldestReadMs":null,"exitBlockers":[],"stuckAfterMs":null}},"adminChannel":{"problem":"none","restartAdvised":false,"lostInstances":0}}}"#,
            ),
        ),
        (
            "shutdownForced",
            t(
                r#"{"shutdownForced":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false,"abandoned":{"locks":1,"revocations":1,"count":2,"pending":1,"notSaved":1,"unknown":0},"runningOperations":[{"kind":"lockSave","count":1}]}}"#,
            ),
        ),
        (
            "shutdownAbandoned",
            t(
                r#"{"shutdownAbandoned":{"shown":{"lifecycle":"draining","exitBlockers":["operationsRunning","shutdownFailed"],"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":true}}}"#,
            ),
        ),
        (
            "shutdownAbandoned",
            t(r#"{"shutdownAbandoned":{"shown":null}}"#),
        ),
        (
            "profiles",
            t(&format!(
                r#"{{"profiles":{{"items":[{PROFILE_VIEW}],"omitted":0,"nextAfter":null}}}}"#
            )),
        ),
        (
            "sshKeys",
            format!(r#"{{"sshKeys":{{"items":[{SSH_KEY_VIEW}],"omitted":1}}}}"#),
        ),
        (
            "hostKeys",
            t(&format!(
                r#"{{"hostKeys":{{"trusted":[{HOST_KEY_VIEW}],"pending":[{HOST_KEY_VIEW}],"omitted":0}}}}"#
            )),
        ),
        (
            "approvalKeys",
            t(
                r#"{"approvalKeys":{"items":[{"deviceId":"<DEV>","keyFingerprint":"<FP>","status":"pending","enrolledAt":null}],"omitted":0}}"#,
            ),
        ),
        (
            "rooms",
            t(
                r#"{"rooms":{"items":[{"roomId":"room-0123456789abcdef0123456789abcdef","name":"app server","kind":"ssh","profileId":"prof-0123456789abcdef0123456789abcdef","creatorDeviceId":"<DEV>","session":true}],"omitted":0}}"#,
            ),
        ),
        (
            "configSaved",
            t(
                r#"{"configSaved":{"change":{"hostKeyForgotten":{"host":"host.example","port":22}},"save":"savedRollbackProtectionBehind"}}"#,
            ),
        ),
        (
            "network",
            t(
                r#"{"network":{"saved":{"serverName":null,"lanAccess":false,"lanAddress":null,"servicePort":18443,"pairingPort":18444,"externalAccess":false,"externalHost":null},"candidates":["192.168.0.10","fd00::5"],"running":{"addressMissing":"192.168.0.9"},"servicePort":18443,"pairingPort":18444,"restartNeeded":true}}"#,
            ),
        ),
        (
            "execProfiles",
            format!(
                r#"{{"execProfiles":{{"items":[{EXEC_VIEW}],"omitted":1,"nextAfter":"{EXEC_ID}"}}}}"#
            ),
        ),
        (
            "execProfileReview",
            format!(r#"{{"execProfileReview":{EXEC_REVIEW}}}"#),
        ),
    ]
}

const PROFILE_ID: &str = "prof-0123456789abcdef0123456789abcdef";
const KEY_ID: &str = "key-0123456789abcdef0123456789abcdef";
const SSH_FP: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
const PROFILE_VIEW: &str = r#"{"profileId":"prof-0123456789abcdef0123456789abcdef","kind":"db","envLabel":"prod","user":"ro","host":"db.example","port":3306,"database":"shop","dialect":"postgres","authMethod":"password","keyId":null,"readOnly":true,"tunnel":{"user":"jump","host":"10.0.0.1","port":22,"authMethod":"key","keyId":"key-0123456789abcdef0123456789abcdef"},"logs":[],"tlsAnchorSha256":"sha256:0000000000000000000000000000000000000000000000000000000000000000","tlsServerName":"db.lan","channelBinding":"required","enabled":false,"digest":"sha256:abababababababababababababababababababababababababababababababab"}"#;
const SSH_KEY_VIEW: &str = r#"{"keyId":"key-0123456789abcdef0123456789abcdef","name":"ops key","algorithm":"ssh-ed25519","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","cipher":"aes256-ctr","importedAt":1700000000,"inUse":true,"profiles":["prof-0123456789abcdef0123456789abcdef"],"profilesOmitted":0,"activeSessions":1}"#;
const HOST_KEY_VIEW: &str = r#"{"host":"host.example","port":22,"algorithm":"ssh-ed25519","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}"#;

/// One success of each configuration change.
fn config_saved() -> Vec<(&'static str, String)> {
    let profile = format!(r#"{{"profileId":"{PROFILE_ID}"}}"#);
    let exec = format!(r#"{{"profileId":"{EXEC_ID}"}}"#);
    let approval = t(r#"{"deviceId":"<DEV>","keyFingerprint":"<FP>"}"#);
    let one = |done: &str, body: &str| {
        format!(r#"{{"configSaved":{{"change":{{"{done}":{body}}},"save":"saved"}}}}"#)
    };
    vec![
        ("profileCreate", one("profileCreated", &profile)),
        ("profileUpdate", one("profileUpdated", &profile)),
        ("profileDisable", one("profileDisabled", &profile)),
        ("sshKeyImport", one("sshKeyImported", SSH_KEY_VIEW)),
        (
            "sshKeyRemove",
            one("sshKeyRemoved", &format!(r#"{{"keyId":"{KEY_ID}"}}"#)),
        ),
        ("hostKeyApprove", one("hostKeyApproved", HOST_KEY_VIEW)),
        (
            "hostKeyForget",
            one("hostKeyForgotten", r#"{"host":"host.example","port":22}"#),
        ),
        ("approvalKeyApprove", one("approvalKeyApproved", &approval)),
        ("approvalKeyRevoke", one("approvalKeyRevoked", &approval)),
        (
            "roomRemove",
            one(
                "roomRemoved",
                r#"{"roomId":"room-0123456789abcdef0123456789abcdef"}"#,
            ),
        ),
        (
            "networkSet",
            one(
                "networkSaved",
                r#"{"serverName":"Home PC","lanAccess":true,"lanAddress":"192.168.0.10","servicePort":18443,"pairingPort":18444,"externalAccess":false,"externalHost":"home.example.net"}"#,
            ),
        ),
        (
            "devicePermissionSet",
            one(
                "devicePermissionSet",
                &t(r#"{"deviceId":"<DEV>","permission":"room.create","granted":false}"#),
            ),
        ),
        ("execProfileCreate", one("execProfileCreated", &exec)),
        ("execProfileUpdate", one("execProfileUpdated", &exec)),
        ("execProfileReapprove", one("execProfileReapproved", &exec)),
        ("execProfileDisable", one("execProfileDisabled", &exec)),
        (
            "execProfileCwdLabelsSet",
            one("execProfileCwdLabelsSaved", &exec),
        ),
    ]
}

/// Every outcome, one per row of the "what each result means" table (plus the variants of the
/// save results).
fn outcomes() -> Vec<(&'static str, String)> {
    let save = |name: &'static str, body: &str| -> (&'static str, String) { (name, t(body)) };
    vec![
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"saved":{}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"superseded":{}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"notSaved":{"reason":"writeFailed"}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"notSaved":{"reason":"refused"}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"notSaved":{"reason":"closed"}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"unknown":{}}}}"#,
        ),
        save(
            "lockSave",
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"savedRollbackProtectionBehind":{}}}}"#,
        ),
        save(
            "revoked",
            r#"{"revoked":{"deviceId":"<DEV>","save":{"saved":{}}}}"#,
        ),
        save(
            "revoked",
            r#"{"revoked":{"deviceId":"<DEV>","save":{"notSaved":{"reason":"closed"}}}}"#,
        ),
        save(
            "revoked",
            r#"{"revoked":{"deviceId":"<DEV>","save":{"unknown":{}}}}"#,
        ),
        save(
            "revoked",
            r#"{"revoked":{"deviceId":"<DEV>","save":{"savedRollbackProtectionBehind":{}}}}"#,
        ),
        save(
            "alreadyRevoked",
            r#"{"alreadyRevoked":{"deviceId":"<DEV>","save":{"saved":{}}}}"#,
        ),
        save(
            "alreadyRevoked",
            r#"{"alreadyRevoked":{"deviceId":"<DEV>","save":{"unknown":{}}}}"#,
        ),
        save("unlocked", r#"{"unlocked":{"save":"saved"}}"#),
        save(
            "unlocked",
            r#"{"unlocked":{"save":"savedRollbackProtectionBehind"}}"#,
        ),
        save("stillLocked", r#"{"stillLocked":{}}"#),
        save(
            "stillLockedRestartUncertain",
            r#"{"stillLockedRestartUncertain":{}}"#,
        ),
        save("unlockSuperseded", r#"{"unlockSuperseded":{}}"#),
        save(
            "pairingStarted",
            r#"{"pairingStarted":{"sessionId":"<SESS>"}}"#,
        ),
        save(
            "registeredAwaitingCollection",
            r#"{"registeredAwaitingCollection":{"deviceId":"<DEV>"}}"#,
        ),
        save(
            "notRegistered",
            r#"{"notRegistered":{"retry":"checkSnapshot"}}"#,
        ),
        save("endedAndWithdrawn", r#"{"endedAndWithdrawn":{}}"#),
        save(
            "notWithdrawn",
            r#"{"notWithdrawn":{"deviceId":"<DEV>","persistence":"notSaved"}}"#,
        ),
        save(
            "notWithdrawn",
            r#"{"notWithdrawn":{"deviceId":"<DEV>","persistence":"unknown"}}"#,
        ),
        save(
            "notWithdrawn",
            r#"{"notWithdrawn":{"deviceId":"<DEV>","persistence":"savedRollbackProtectionBehind"}}"#,
        ),
        save(
            "approvalStopped",
            r#"{"approvalStopped":{"code":"lockedBeforeWrite"}}"#,
        ),
        save(
            "approvalStopped",
            r#"{"approvalStopped":{"code":"pairingEndedBeforeWrite"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"lockedDuringStart"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"otherSessionActive"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"previousPortBusy"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"shutdownDuringStart"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"setupFailed"}}"#,
        ),
        save(
            "pairingStartFailed",
            r#"{"pairingStartFailed":{"code":"nothingCanBeSaved"}}"#,
        ),
        save("notRegistered", r#"{"notRegistered":{"retry":"never"}}"#),
        save("internal", r#"{"internal":{}}"#),
    ]
}

/// The reasons of `{"notStarted":{"reason":...}}`, which is a result of its own, not an error code.
const NOT_STARTED_REASONS: &[&str] = &[
    "inProgress",
    "tooManyOperations",
    "tooManyStarts",
    "savingStopped",
];

const ERROR_CODES: &[&str] = &[
    "pairingChanged",
    "pairingActive",
    "staleSession",
    "sessionNotOpen",
    "emergencyLocked",
    "pairingFailed",
    "deviceNotFound",
    "lockEpochMismatch",
    "lockSavePending",
    "notLocked",
    "idConflict",
    "instanceChanged",
    "busy",
    "storageBusy",
    "rateLimited",
    "shuttingDown",
    "notShuttingDown",
    "unsavedChanged",
    "nothingUnsaved",
    "shutdownFinished",
    "notStuck",
    "invalidProfile",
    "forbiddenTarget",
    "itemNotFound",
    "fileUnreadable",
    "keyNotEncrypted",
    "keyUnsupported",
    "keyInUse",
    "alreadyExists",
    "tooMany",
    "notPending",
    "fingerprintMismatch",
    "codeMismatch",
    "configLocked",
    "configNotSaved",
    "configSaveUnknown",
    "invalidSetting",
    "roomRunning",
    "wrongPassphrase",
    "replyUnavailable",
    "internal",
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    First,
    FirstReply,
    Request,
    Response,
}

fn decodes(kind: Kind, doc: &str) -> Result<(), ProtoError> {
    let b = doc.as_bytes();
    match kind {
        Kind::First => decode_first_frame(b).map(drop),
        Kind::FirstReply => decode_first_reply(b).map(drop),
        Kind::Request => decode_request(b).map(drop),
        Kind::Response => decode_response(b).map(drop),
    }
}

/// Every valid document, with the way to decode it.
fn corpus() -> Vec<(Kind, String)> {
    let mut v = Vec::new();
    for (_, d) in FIRST_FRAMES {
        v.push((Kind::First, t(d)));
    }
    for (_, d) in FIRST_REPLIES {
        v.push((Kind::FirstReply, t(d)));
    }
    for (_, c) in commands() {
        v.push((Kind::Request, req_doc(&c)));
    }
    for (_, r) in ok_results() {
        v.push((Kind::Response, ok_doc(&r)));
    }
    for (_, o) in outcomes() {
        v.push((Kind::Response, done_doc(&o)));
    }
    for code in ERROR_CODES {
        v.push((
            Kind::Response,
            resp_doc(&format!(r#"{{"error":{{"code":"{code}"}}}}"#)),
        ));
    }
    for reason in NOT_STARTED_REASONS {
        v.push((
            Kind::Response,
            resp_doc(&format!(r#"{{"notStarted":{{"reason":"{reason}"}}}}"#)),
        ));
    }
    let invalid = resp_doc(r#"{"error":{"code":"invalidRequest"}}"#);
    let id = format!(r#""id":"{REQ}""#);
    v.push((Kind::Response, invalid.replace(&id, r#""id":null"#)));
    v
}

// ---- frozen first frames ------------------------------------------------------------------

#[test]
fn frozen_first_frames_match_the_spec_json_exactly() {
    for (name, doc) in FIRST_FRAMES {
        let parsed = decode_first_frame(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let again = encode_first_frame(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(again.as_bytes()).unwrap(),
            *doc,
            "{name} must encode to the spec text"
        );
    }
    match decode_first_frame(FIRST_FRAMES[0].1.as_bytes()).unwrap() {
        FirstFrame::Hello(h) => {
            assert_eq!(h.protocol.get(), 1);
            assert_eq!(h.client.as_str(), "gui");
            assert_eq!(h.client_version.as_str(), "0.1.0");
        }
        other => panic!("{other:?}"),
    }
    match decode_first_frame(FIRST_FRAMES[2].1.as_bytes()).unwrap() {
        FirstFrame::StopGracefully(s) => {
            assert_eq!(s.request_id.to_string(), REQ);
            assert_eq!(s.instance_id.to_string(), INST);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn frozen_replies_match_the_spec_json_exactly() {
    for (name, doc) in FIRST_REPLIES {
        let parsed = decode_first_reply(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.wire_name(), *name);
        let again = encode_first_reply(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(again.as_bytes()).unwrap(),
            *doc,
            "{name}"
        );
    }
    // The text in the design document, with its example values.
    let spec = r#"{"helloOk":{"protocol":1,"daemonVersion":"0.1.0","instanceId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","bridgeId":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","seq":12}}"#;
    assert!(decode_first_reply(spec.as_bytes()).is_ok());
    match decode_first_reply(FIRST_REPLIES[2].1.as_bytes()).unwrap() {
        FirstReply::LockApplied(l) => {
            assert_eq!(l.lock_epoch.to_daemon(), 4);
            assert_eq!(l.connections_cut, 2);
            assert_eq!(l.persistence, FrozenPersistence::Pending);
            assert_eq!(l.seq.get(), 13);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn frozen_first_frames_can_never_carry_approval_or_unlock() {
    let forbidden = [
        r#"{"pairingApprove":{"shown":{"sessionId":"<SESS>","pairingId":"<PAIR>","sas":"<SAS>","deviceSpkiFingerprint":"<FP>","deviceName":"Pixel","platform":"android"}}}"#,
        r#"{"emergencyUnlock":{"expectedLockEpoch":4}}"#,
        r#"{"shutdown":{}}"#,
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"snapshot":{}}"#,
        r#"{"emergencyLock":{}}"#,
        r#"{"deviceRevoke":{"deviceId":"<DEV>"}}"#,
    ];
    for doc in forbidden {
        assert!(decode_first_frame(t(doc).as_bytes()).is_err(), "{doc}");
    }
    // (`extra_keys_never_turn_a_frozen_frame_into_something_else` covers extra keys.)
    // A normal request is not a first frame, and a first frame is not a request.
    for (_, c) in commands() {
        assert!(decode_first_frame(req_doc(&c).as_bytes()).is_err());
    }
    for (_, d) in FIRST_FRAMES {
        assert!(decode_request(d.as_bytes()).is_err());
    }
}

#[test]
fn lock_now_and_stop_need_no_hello_but_stop_needs_the_instance() {
    // Both decode on their own as the first frame of a connection.
    assert!(matches!(
        decode_first_frame(FIRST_FRAMES[1].1.as_bytes()).unwrap(),
        FirstFrame::LockNow(_)
    ));
    assert!(matches!(
        decode_first_frame(FIRST_FRAMES[2].1.as_bytes()).unwrap(),
        FirstFrame::StopGracefully(_)
    ));
    let no_instance = t(r#"{"stopGracefully":{"magic":"agettalk-admin","requestId":"<REQ>"}}"#);
    assert!(decode_first_frame(no_instance.as_bytes()).is_err());
    let null_instance =
        t(r#"{"stopGracefully":{"magic":"agettalk-admin","requestId":"<REQ>","instanceId":null}}"#);
    assert!(decode_first_frame(null_instance.as_bytes()).is_err());
}

#[test]
fn hello_fields() {
    let hello = |magic: &str, proto: &str, client: &str, ver: &str| {
        format!(
            r#"{{"hello":{{"magic":"{magic}","protocol":{proto},"client":"{client}","clientVersion":"{ver}"}}}}"#
        )
    };
    assert!(decode_first_frame(hello("agettalk-admin", "1", "gui", "0.1.0").as_bytes()).is_ok());
    // A newer client keeps parsing, so the daemon can answer helloMismatch.
    assert!(decode_first_frame(hello("agettalk-admin", "2", "gui", "0.1.0").as_bytes()).is_ok());
    assert!(
        decode_first_frame(hello("agettalk-admin", "4294967295", "cli", "1").as_bytes()).is_ok()
    );
    for bad in [
        hello("agettalk-admiN", "1", "gui", "0.1.0"),
        hello("", "1", "gui", "0.1.0"),
        hello("agettalk-admin", "0", "gui", "0.1.0"),
        hello("agettalk-admin", "-1", "gui", "0.1.0"),
        hello("agettalk-admin", "1.0", "gui", "0.1.0"),
        hello("agettalk-admin", "4294967296", "gui", "0.1.0"),
        hello("agettalk-admin", "\"1\"", "gui", "0.1.0"),
        hello("agettalk-admin", "1", "GUI", "0.1.0"),
        hello("agettalk-admin", "1", "", "0.1.0"),
        hello("agettalk-admin", "1", "gui", ""),
        hello("agettalk-admin", "1", "gui", "0.1 0"),
        hello("agettalk-admin", "1", &"g".repeat(33), "0.1.0"),
        hello("agettalk-admin", "1", "gui", &"1".repeat(33)),
    ] {
        assert!(decode_first_frame(bad.as_bytes()).is_err(), "{bad}");
    }
    assert!(
        decode_first_frame(
            hello("agettalk-admin", "1", &"g".repeat(32), &"1".repeat(32)).as_bytes()
        )
        .is_ok()
    );
}

#[test]
fn hello_mismatch_supported_list() {
    let doc = |list: &str| {
        t(&format!(
            r#"{{"helloMismatch":{{"supported":{list},"daemonVersion":"0.1.0","instanceId":"<INST>"}}}}"#
        ))
    };
    for ok in ["[1]", "[1,2]", "[1,2,3,4,5,6,7,8]"] {
        assert!(decode_first_reply(doc(ok).as_bytes()).is_ok(), "{ok}");
    }
    for bad in [
        "[]",
        "[0]",
        "[2,1]",
        "[1,1]",
        "[1,2,3,4,5,6,7,8,9]",
        "1",
        "null",
        "{}",
    ] {
        assert!(decode_first_reply(doc(bad).as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn refused_codes_and_unrecognized_values() {
    for code in ["invalidFrame", "busy", "instanceChanged", "internal"] {
        let d = format!(r#"{{"refused":{{"code":"{code}"}}}}"#);
        let r = decode_first_reply(d.as_bytes()).unwrap();
        assert_eq!(encode_first_reply(&r).unwrap().as_bytes(), d.as_bytes());
    }
    // A code from a newer daemon is received but can never be sent.
    let newer = decode_first_reply(br#"{"refused":{"code":"someNewCode"}}"#).unwrap();
    match &newer {
        FirstReply::Refused(r) => assert_eq!(r.code, RefusedCode::Unrecognized),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        encode_first_reply(&newer).err(),
        Some(ProtoError::Unsendable)
    );
    for bad in [
        r#""bad code!""#,
        r#""""#,
        r#"null"#,
        r#"{"busy":null}"#,
        r#"["busy"]"#,
    ] {
        let d = format!(r#"{{"refused":{{"code":{bad}}}}}"#);
        assert!(decode_first_reply(d.as_bytes()).is_err(), "{d}");
    }
}

// ---- requests and results: literal JSON --------------------------------------------------

#[test]
fn every_command_matches_its_literal_json() {
    for (name, cmd) in commands() {
        let doc = req_doc(&cmd);
        let parsed = decode_request(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.cmd.wire_name(), name);
        assert_eq!(parsed.id.to_string(), REQ);
        assert_eq!(parsed.instance_id.to_string(), INST);
        let frame = encode_request(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
    }
}

#[test]
fn command_arguments_are_typed() {
    let r =
        decode_request(req_doc(&t(r#"{"devicesList":{"after":"<DEV>","limit":7}}"#)).as_bytes())
            .unwrap();
    match r.cmd {
        Command::DevicesList(d) => {
            assert_eq!(d.after.unwrap().to_string(), DEV);
            assert_eq!(d.limit.get(), 7);
        }
        other => panic!("{other:?}"),
    }
    let r = decode_request(
        req_doc(&t(
            r#"{"pairingApprove":{"shown":{"sessionId":"<SESS>","pairingId":"<PAIR>","sas":"<SAS>","deviceSpkiFingerprint":"<FP>","deviceName":"Pixel","platform":"ios"}}}"#,
        ))
        .as_bytes(),
    )
    .unwrap();
    match r.cmd {
        Command::PairingApprove(a) => {
            assert_eq!(a.shown.sas.expose(), SAS_MARK);
            assert_eq!(a.shown.platform, Platform::Ios);
            assert_eq!(a.shown.device_name.as_str(), "Pixel");
            assert_eq!(a.shown.device_spki_fingerprint.as_str(), FP);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_ok_result_matches_its_literal_json() {
    for (name, ok) in ok_results() {
        let doc = ok_doc(&ok);
        let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        match &parsed.result {
            CommandResult::Ok(r) => assert_eq!(r.wire_name(), name),
            other => panic!("{other:?}"),
        }
        assert_eq!(parsed.seq.get(), 42);
        let frame = encode_response(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
    }
}

#[test]
fn every_outcome_matches_its_literal_json() {
    let mut seen = std::collections::BTreeSet::new();
    for (name, outcome) in outcomes() {
        seen.insert(name);
        let doc = done_doc(&outcome);
        let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let CommandResult::Ok(OkResult::OperationDone(done)) = &parsed.result else {
            panic!("not operationDone")
        };
        assert_eq!(done.outcome.wire_name(), name);
        let frame = encode_response(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{outcome}"
        );
    }
    // Every row of the meaning table has its own outcome.
    for needed in [
        "lockSave",
        "revoked",
        "alreadyRevoked",
        "unlocked",
        "stillLocked",
        "stillLockedRestartUncertain",
        "unlockSuperseded",
        "pairingStarted",
        "registeredAwaitingCollection",
        "notRegistered",
        "endedAndWithdrawn",
        "notWithdrawn",
        "approvalStopped",
        "pairingStartFailed",
        "internal",
    ] {
        assert!(seen.contains(needed), "{needed}");
    }
}

#[test]
fn lock_results_keep_every_distinction() {
    use LockSaveResult::*;
    let result = |body: &str| {
        let doc = done_doc(&t(&format!(
            r#"{{"lockSave":{{"lockEpoch":4,"lockNumber":"1","result":{body}}}}}"#
        )));
        let r = decode_response(doc.as_bytes()).unwrap();
        let CommandResult::Ok(OkResult::OperationDone(d)) = r.result else {
            panic!()
        };
        let Outcome::LockSave(l) = d.outcome else {
            panic!()
        };
        l.result
    };
    assert_eq!(result(r#"{"saved":{}}"#), Saved(Empty {}));
    assert_eq!(result(r#"{"superseded":{}}"#), Superseded(Empty {}));
    assert_eq!(result(r#"{"unknown":{}}"#), Unknown(Empty {}));
    assert_eq!(
        result(r#"{"savedRollbackProtectionBehind":{}}"#),
        SavedRollbackProtectionBehind(Empty {})
    );
    for (text, reason) in [
        ("writeFailed", NotSavedReason::WriteFailed),
        ("refused", NotSavedReason::Refused),
        ("closed", NotSavedReason::Closed),
    ] {
        assert_eq!(
            result(&format!(r#"{{"notSaved":{{"reason":"{text}"}}}}"#)),
            NotSaved(proto::NotSaved { reason })
        );
    }
    // "Applied now" and "saved" are different types and different words on the wire.
    let applied = decode_response(
        ok_doc(&t(
            r#"{"lockApplied":{"lockEpoch":4,"lockNumber":"1","connectionsCut":2,"persistence":"pending"}}"#,
        ))
        .as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        applied.result,
        CommandResult::Ok(OkResult::LockApplied(_))
    ));
    // `lockApplied` can not say "saved".
    for bad in [
        "saved",
        "superseded",
        "unknown",
        "savedRollbackProtectionBehind",
    ] {
        let d = ok_doc(&t(&format!(
            r#"{{"lockApplied":{{"lockEpoch":4,"lockNumber":"1","connectionsCut":2,"persistence":"{bad}"}}}}"#
        )));
        assert!(decode_response(d.as_bytes()).is_err(), "{bad}");
    }
    // There is no generic success in an outcome.
    for bad in ["success", "ok", "done", "applied"] {
        let d = done_doc(&format!(r#"{{"{bad}":{{}}}}"#));
        assert!(decode_response(d.as_bytes()).is_err(), "{bad}");
    }
    for bad in [
        r#""saved""#,
        r#""notSaved""#,
        r#"{"notSaved":{}}"#,
        r#"{"notSaved":{"reason":"nope"}}"#,
    ] {
        let d = done_doc(&t(&format!(
            r#"{{"lockSave":{{"lockEpoch":4,"lockNumber":"1","result":{bad}}}}}"#
        )));
        assert!(decode_response(d.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn every_error_code_matches_its_literal_json() {
    for code in ERROR_CODES {
        let d = resp_doc(&format!(r#"{{"error":{{"code":"{code}"}}}}"#));
        let r = decode_response(d.as_bytes()).unwrap();
        assert_eq!(encode_response(&r).unwrap().as_bytes(), d.as_bytes());
    }
    assert_eq!(ERROR_CODES.len() + 1, ErrorCode::ALL.len()); // plus `invalidRequest`
    for bad in ["", "a b", "a.b", &"a".repeat(33)] {
        let d = resp_doc(&format!(r#"{{"error":{{"code":"{bad}"}}}}"#));
        assert!(decode_response(d.as_bytes()).is_err(), "{bad}");
    }
    // No generic "success" next to ok and error.
    assert!(decode_response(resp_doc(r#"{"success":{}}"#).as_bytes()).is_err());
}

#[test]
fn accepted_operation_id_must_equal_the_request_id() {
    let other = ok_doc(&t(r#"{"accepted":{"operationId":"<DEV>"}}"#));
    assert!(decode_response(other.as_bytes()).is_err());
    let other = ok_doc(&t(
        r#"{"revokeApplied":{"deviceId":"<DEV>","operationId":"<SESS>"}}"#,
    ));
    assert!(decode_response(other.as_bytes()).is_err());
}

#[test]
fn snapshot_literal_and_fields() {
    let r =
        decode_response(ok_doc(&t(&format!(r#"{{"snapshot":{SNAPSHOT}}}"#))).as_bytes()).unwrap();
    let CommandResult::Ok(OkResult::Snapshot(s)) = r.result else {
        panic!()
    };
    assert_eq!(s.lifecycle.known(), Some(Lifecycle::Running));
    assert_eq!(s.mode, Mode::Normal);
    assert_eq!(s.server_name.as_ref().unwrap().as_str(), "거실 PC");
    let addr = s.service_addr.unwrap().get();
    assert_eq!(addr.to_string(), "127.0.0.1:18443");
    assert!(!s.first_run);
    let lock = s.lock();
    assert!(lock.locked);
    assert_eq!(lock.epoch.to_daemon(), 4);
    assert_eq!(lock.number.for_display(), Some(1));
    let pending = LockPersistence::Known(SaveState::Pending);
    assert_eq!(lock.persistence, pending);
    assert_eq!(s.device_count, 2);
    assert_eq!(s.connected_device_count, 1);
    assert_eq!(s.devices_revision.get(), 9);
    // The unsaved revision is kept.
    assert_eq!(s.unsaved.revision().get(), 6);
    assert_eq!(s.unsaved.reported_count(), 2);
    assert_eq!(s.unsaved.saving_stopped(), SavingStopped::NotReported);
    let details = s.unsaved.details().unwrap();
    assert_eq!(numbers(details.counts()), (1, 1, 2, 1, 1, 0));
    assert_eq!((details.items().len(), details.items_omitted()), (2, 0));
    let p = s.pairing.unwrap();
    assert_eq!(p.phase, PairingPhase::Pending);
    assert_eq!(p.remaining_ms.get(), 71000);
    assert_eq!(p.request.unwrap().sas.unwrap().expose(), SAS_MARK);
}

/// A32: `adminChannel` is in every state reply, strict at its own level (a missing, unknown or
/// repeated key is refused), with no wildcard value: an unknown problem is `uncertain`, and lost
/// instances are always shown as proven. The daemon's report goes through unchanged.
#[test]
fn admin_channel_is_strict_in_every_state_reply() {
    let ok = |d: String| decode_response(d.as_bytes()).is_ok();
    let fields = r#""problem":"none","restartAdvised":false,"lostInstances":0"#;
    for kind in STATE_KINDS {
        let doc = state_doc(kind, "running", (true, r#""pending""#), &t(UNSAVED));
        assert!(ok(doc.clone()), "{kind}");
        let edit = |to: &str| doc.replace(&format!("{{{fields}}}"), to);
        assert!(!ok(edit("null")), "{kind}");
        assert!(!ok(edit("{}")), "{kind}");
        let missing = doc.replace(&format!(r#","adminChannel":{{{fields}}}"#), "");
        assert!(!ok(missing), "{kind}");
        for bad in [
            r#"{"problem":"none","restartAdvised":false}"#,
            r#"{"problem":"none","restartAdvised":false,"lostInstances":0,"x":1}"#,
            r#"{"problem":"none","problem":"none","restartAdvised":false,"lostInstances":0}"#,
            r#"{"problem":1,"restartAdvised":false,"lostInstances":0}"#,
            r#"{"problem":"none","restartAdvised":0,"lostInstances":0}"#,
            r#"{"problem":"none","restartAdvised":false,"lostInstances":-1}"#,
            r#"{"problem":"none","restartAdvised":false,"lostInstances":9007199254740992}"#,
        ] {
            assert!(!ok(edit(bad)), "{kind}: {bad}");
        }
        let decoded = |to: &str| {
            let reply = decode_response(edit(to).as_bytes()).unwrap();
            let CommandResult::Ok(result) = reply.result else {
                panic!("{to}")
            };
            match result {
                OkResult::Snapshot(s) => s.admin_channel,
                OkResult::SnapshotMinimal(s) => s.admin_channel,
                OkResult::Shutdown(s) => s.admin_channel,
                _ => panic!("{to}"),
            }
        };
        let future = decoded(r#"{"problem":"gone","restartAdvised":true,"lostInstances":0}"#);
        assert_eq!(future.problem, AdminChannelProblem::Uncertain);
        assert!(future.restart_advised);
        let odd = decoded(r#"{"problem":"none","restartAdvised":false,"lostInstances":3}"#);
        assert_eq!(odd.shown_problem(), AdminChannelProblem::Proven);
        let none = decoded(&format!("{{{fields}}}"));
        assert_eq!(none.shown_problem(), AdminChannelProblem::None);
    }
    // What the daemon puts in is what is sent, in every kind of state reply.
    let channel = AdminChannel {
        problem: AdminChannelProblem::Proven,
        restart_advised: true,
        lost_instances: SafeU64::new(2).unwrap(),
    };
    let wire = r#""adminChannel":{"problem":"proven","restartAdvised":true,"lostInstances":2}"#;
    let mut snapshot = parse_snapshot();
    snapshot.admin_channel = channel;
    let sent = encode_response(&snapshot_response(snapshot.clone())).unwrap();
    assert!(String::from_utf8_lossy(sent.as_bytes()).contains(wire));
    assert_eq!(snapshot.minimal().admin_channel, channel);
    assert_eq!(
        AdminChannel::NOT_CONFIRMED.problem,
        AdminChannelProblem::Uncertain
    );
}

#[test]
fn snapshot_field_rules() {
    let snap = |edit: &dyn Fn(String) -> String| {
        ok_doc(&t(&format!(r#"{{"snapshot":{}}}"#, edit(t(SNAPSHOT)))))
    };
    let ok = |d: String| decode_response(d.as_bytes()).is_ok();
    assert!(ok(snap(&|s| s)));
    assert!(ok(snap(
        &|s| s.replace(r#""mode":"normal""#, r#""mode":"quarantine""#)
    )));
    assert!(ok(snap(
        &|s| s.replace(r#""mode":"normal""#, r#""mode":"read-only-2""#)
    )));
    assert!(!ok(snap(
        &|s| s.replace(r#""mode":"normal""#, r#""mode":"quarantine!""#)
    )));
    assert!(!ok(snap(
        &|s| s.replace(r#""mode":"normal""#, r#""mode":{"normal":null}"#)
    )));
    // An unknown lifecycle can't hide the lock state, but it must still be a short label.
    for (lifecycle, decodes) in [
        ("blockedUnsaved", true),
        ("stopped", true),
        ("st opped", false),
        ("", false),
    ] {
        let lifecycle = format!(r#""lifecycle":"{lifecycle}""#);
        assert_eq!(
            ok(snap(&|s| s.replace(r#""lifecycle":"running""#, &lifecycle))),
            decodes,
            "{lifecycle}"
        );
    }
    assert!(!ok(snap(
        &|s| s.replace("127.0.0.1:18443", "127.0.0.1:018443")
    )));
    assert!(!ok(snap(
        &|s| s.replace("127.0.0.1:18443", "localhost:18443")
    )));
    assert!(ok(snap(&|s| s.replace("127.0.0.1:18443", "[::1]:18443"))));
    assert!(!ok(snap(
        &|s| s.replace(r#""firstRun":false"#, r#""firstRun":0"#)
    )));
    assert!(!ok(snap(
        &|s| s.replace(r#""firstRun":false"#, r#""firstRun":"false""#)
    )));
    // The counts are read separately, so they don't have to agree.
    assert!(ok(snap(&|s| s.replace(
        r#""connectedDeviceCount":1"#,
        r#""connectedDeviceCount":3"#
    ))));
    // no pairing session
    assert!(ok(snap(&|s| {
        let a = s.find(r#""pairing":{"#).unwrap();
        let b = s.find(r#","deviceCount""#).unwrap();
        format!("{}\"pairing\":null{}", &s[..a], &s[b..])
    })));
    // names
    assert!(!ok(snap(&|s| s.replace("거실 PC", "PC\u{202e}"))));
    assert!(!ok(snap(&|s| s.replace("거실 PC", "PC \u{1F600}"))));
    assert!(!ok(snap(&|s| s.replace("거실 PC", "   "))));
    assert!(!ok(snap(&|s| s.replace("거실 PC", ""))));
    // fingerprint
    assert!(!ok(snap(&|s| s.replacen(
        FP,
        &FP.replace("sha256:", "sha512:"),
        1
    ))));
    assert!(!ok(snap(&|s| s.replacen(FP, &FP[..FP.len() - 1], 1))));
    assert!(!ok(snap(&|s| s.replacen(FP, &format!("{FP}A"), 1))));
    assert!(!ok(snap(&|s| s.replacen(
        FP,
        &format!("{}R", &FP[..FP.len() - 1]),
        1
    )))); // non-canonical last char
    assert!(!ok(snap(&|s| s.replacen(FP, &FP.replace('a', "+"), 1))));
    assert!(!ok(snap(&|s| s.replacen(FP, &FP.replace('a', "="), 1))));
    assert!(!ok(snap(&|s| s.replacen(FP, &FP.to_uppercase(), 1))));
}

#[test]
fn pairing_phase_request_and_sas_rules() {
    // phase x (no request | request without sas | request with sas)
    let phases = [
        "open",
        "awaitingReveal",
        "pending",
        "approving",
        "approvedNotCollected",
        "resultReturned",
        "rejected",
        "closed",
    ];
    for phase in phases {
        for (shape, request) in [
            ("none", "null".to_string()),
            (
                "no sas",
                t(
                    r#"{"pairingId":"<PAIR>","deviceName":"Pixel","platform":"android","deviceSpkiFingerprint":"<FP>","sas":null}"#,
                ),
            ),
            (
                "sas",
                t(
                    r#"{"pairingId":"<PAIR>","deviceName":"Pixel","platform":"android","deviceSpkiFingerprint":"<FP>","sas":"<SAS>"}"#,
                ),
            ),
        ] {
            let view = t(&format!(
                r#"{{"sessionId":"<SESS>","phase":"{phase}","remainingMs":1000,"request":{request}}}"#
            ));
            let doc = ok_doc(&t(&format!(r#"{{"snapshot":{}}}"#, {
                let a = SNAPSHOT.find(r#""pairing":{"#).unwrap();
                let b = SNAPSHOT.find(r#","deviceCount""#).unwrap();
                format!("{}\"pairing\":{view}{}", &SNAPSHOT[..a], &SNAPSHOT[b..])
            })));
            let allowed = match (phase, shape) {
                ("awaitingReveal", "no sas") => true,
                ("pending", "sas") => true,
                ("awaitingReveal" | "pending", _) => false,
                (_, "none") => true,
                _ => false,
            };
            assert_eq!(
                decode_response(doc.as_bytes()).is_ok(),
                allowed,
                "phase {phase}, request {shape}"
            );
        }
    }
}

#[test]
fn qr_payload_rules() {
    let qr = |edit: &dyn Fn(String) -> String| {
        let base = t(
            r#"{"v":1,"bridgeId":"<BRIDGE>","serverName":"거실 PC","endpoint":"wss://127.0.0.1:18443/ws","pairingEndpoint":"https://127.0.0.1:18444","serverKeyFingerprint":"<FP>","pairingToken":"<TOKEN>","expiresAt":"2026-12-01T00:02:00Z"}"#,
        );
        ok_doc(&t(&format!(
            r#"{{"pairingQr":{{"sessionId":"<SESS>","payload":{}}}}}"#,
            edit(base)
        )))
    };
    let ok = |d: String| decode_response(d.as_bytes()).is_ok();
    assert!(ok(qr(&|s| s)));
    assert!(!ok(qr(&|s| s.replace(r#""v":1"#, r#""v":2"#))));
    assert!(!ok(qr(&|s| s.replace(TOKEN_MARK, ""))));
    assert!(!ok(qr(&|s| s.replace(TOKEN_MARK, "tok en"))));
    assert!(!ok(qr(&|s| s.replace(TOKEN_MARK, &"a".repeat(257)))));
    assert!(ok(qr(&|s| s.replace(TOKEN_MARK, &"a".repeat(256)))));
    assert!(!ok(qr(
        &|s| s.replace("wss://127.0.0.1:18443/ws", "wss://a b")
    )));
    assert!(!ok(qr(
        &|s| s.replace(&format!("\"{BRIDGE}\""), "\"NOT-A-UUID\"")
    )));
}

#[test]
fn qr_payload_secret_accepts_the_security_crates_payload() {
    let payload = bridge_protocol::pairing::QrPayload {
        v: 1,
        bridge_id: BRIDGE.to_string(),
        server_name: "Bridge".to_string(),
        endpoint: "wss://127.0.0.1:1/ws".to_string(),
        pairing_endpoint: "https://127.0.0.1:2".to_string(),
        server_key_fingerprint: FP.to_string(),
        pairing_token: TOKEN_MARK.to_string(),
        expires_at: "2026-12-01T00:02:00Z".to_string(),
    };
    let secret = QrPayloadSecret::new(payload.clone()).unwrap();
    assert_eq!(secret.pairing_token(), TOKEN_MARK);
    let json = secret.to_qr_json().unwrap();
    // Same text as the security crate's own serialisation.
    assert_eq!(
        &json[..],
        serde_json::to_string(&payload).unwrap().as_bytes()
    );
    let mut bad = payload;
    bad.pairing_token = "no good".into();
    assert!(QrPayloadSecret::new(bad).is_err());
}

#[test]
fn devices_and_audit_page_rules() {
    let dev = |id: &str| t(DEVICE).replace(DEV, id);
    let page = |items: &[String], next: &str| {
        ok_doc(&format!(
            r#"{{"devices":{{"devicesRevision":1,"items":[{}],"omitted":0,"nextAfter":{next}}}}}"#,
            items.join(",")
        ))
    };
    let ok = |d: String| decode_response(d.as_bytes()).is_ok();
    assert!(ok(page(&[dev(DEV_LOW), dev(DEV)], "null")));
    assert!(ok(page(&[dev(DEV_LOW), dev(DEV)], &format!("\"{DEV}\""))));
    assert!(!ok(page(&[dev(DEV), dev(DEV_LOW)], "null"))); // not sorted
    assert!(!ok(page(&[dev(DEV), dev(DEV)], "null"))); // duplicate id
    assert!(!ok(page(
        &[dev(DEV_LOW), dev(DEV)],
        &format!("\"{DEV_LOW}\"")
    ))); // not the last
    assert!(!ok(page(&[], &format!("\"{DEV}\"")))); // cursor without items
    let fifty: Vec<String> = (0..50)
        .map(|i| dev(&format!("00000000-0000-4000-8000-{i:012x}")))
        .collect();
    assert!(ok(page(&fifty, "null")));
    let mut fifty_one = fifty;
    fifty_one.push(dev(DEV));
    assert!(!ok(page(&fifty_one, "null")));

    // device row rules
    let row = |edit: &dyn Fn(String) -> String| ok(page(&[edit(dev(DEV))], "null"));
    assert!(row(&|s| s));
    // Times are never compared with each other.
    for (registered, expires, revoked) in [(1, 2, 3), (3, 2, 1), (2, 1, 3)] {
        assert!(row(&|s| s
            .replace("1700000000", &registered.to_string())
            .replace("1800000000", &expires.to_string())
            .replace(
                r#"{"notRevoked":{}}"#,
                &format!(r#"{{"revoked":{{"at":{revoked},"save":"saved"}}}}"#)
            )));
    }
    // Null is allowed only where it means "can't be shown".
    for (field, null_allowed) in [
        (r#""name":"Pixel""#, true),
        (r#""serial":"0a1b2c""#, true),
        (r#""registeredAt":1700000000"#, true),
        (r#""expiresAt":1800000000"#, true),
        (r#""platform":"android""#, false),
        (r#""revocation":{"notRevoked":{}}"#, false),
        (r#""permissionsOmitted":0"#, false),
        (r#""connectionCount":1"#, false),
    ] {
        let key = &field[..field.find(':').unwrap()];
        let null = format!("{key}:null");
        assert!(t(DEVICE).contains(field), "{field}");
        assert_eq!(row(&|s| s.replace(field, &null)), null_allowed, "{field}");
    }
    assert!(!row(&|s| s.replace(
        r#"["room.approve","room.read","room.write"]"#,
        r#"["room.read","room.approve"]"#
    )));
    assert!(!row(&|s| s.replace(
        r#"["room.approve","room.read","room.write"]"#,
        r#"["room.read","room.read"]"#
    )));
    assert!(!row(&|s| s.replace("0a1b2c", "0A1B2C")));
    assert!(!row(&|s| s.replace("0a1b2c", "0a1b2")));
    assert!(!row(&|s| s.replace("0a1b2c", &"ab".repeat(21))));
    assert!(row(&|s| s.replace("0a1b2c", &"ab".repeat(20))));
    assert!(row(
        &|s| s.replace(r#""platform":"android""#, r#""platform":"windows""#)
    ));
    assert!(!row(
        &|s| s.replace(r#""connectionCount":1"#, r#""connectionCount":-1"#)
    ));

    // audit
    let audit = |entries: &[(u64, &str)]| {
        let items: Vec<String> = entries
            .iter()
            .map(|(seq, ev)| {
                format!(r#"{{"seq":{seq},"at":1,"event":"{ev}","device":{{"none":{{}}}}}}"#)
            })
            .collect();
        ok_doc(&format!(
            r#"{{"audit":{{"entries":[{}],"omitted":0}}}}"#,
            items.join(",")
        ))
    };
    assert!(ok(audit(&[
        (9, "pairApproved"),
        (8, "pairRejected"),
        (3, "emergencyUnlocked")
    ])));
    assert!(!ok(audit(&[(8, "pairApproved"), (9, "pairApproved")]))); // not newest first
    assert!(!ok(audit(&[(8, "pairApproved"), (8, "pairApproved")])));
    assert!(ok(audit(&[(8, "somethingElse")])));
    assert!(!ok(audit(&[(8, "something else")])));
    let hundred: Vec<(u64, &str)> = (0..100u64).map(|i| (1000 - i, "pairApproved")).collect();
    assert!(ok(audit(&hundred)));
    let mut over = hundred;
    over.push((1, "pairApproved"));
    assert!(!ok(audit(&over)));
}

// ---- strictness ----------------------------------------------------------------------------

#[test]
fn every_corpus_document_is_valid_before_it_is_corrupted() {
    let corpus = corpus();
    let of = |kind| corpus.iter().filter(|(k, _)| *k == kind).count();
    assert_eq!((of(Kind::First), of(Kind::FirstReply)), (3, 5));
    assert_eq!((of(Kind::Request), of(Kind::Response)), (41, 112));
    for (kind, doc) in &corpus {
        assert_eq!(decodes(*kind, doc), Ok(()), "{doc}");
        assert!(doc.len() <= MAX_REQUEST_BYTES || !matches!(kind, Kind::First | Kind::Request));
    }
}

/// The object that is lenient, if the document has one: the body (object 1) of `hello`,
/// `lockNow` and every first reply. Not derived from the decoder.
fn lenient_object(kind: Kind, doc: &str) -> Option<usize> {
    match kind {
        Kind::First if doc.starts_with(r#"{"hello":"#) => Some(1),
        Kind::First if doc.starts_with(r#"{"lockNow":"#) => Some(1),
        Kind::FirstReply => Some(1),
        _ => None,
    }
}

/// Every **strict** object: unknown, duplicate, missing and wrongly shaped keys are refused at
/// every level of every document, including the envelope and every enum map. That includes
/// the outer object of every frozen frame and all of `stopGracefully`.
#[test]
fn strict_objects_reject_every_mutation() {
    let (mut frozen, mut later) = (0, 0);
    for (kind, doc) in corpus() {
        let lenient = lenient_object(kind, &doc);
        for m in mutations(&doc) {
            if Some(m.object) == lenient {
                continue;
            }
            assert_ne!(m.doc, doc, "{}", m.label);
            assert!(
                decodes(kind, &m.doc).is_err(),
                "accepted {}\n  from {doc}\n  to   {}",
                m.label,
                m.doc
            );
            match kind {
                Kind::First | Kind::FirstReply => frozen += 1,
                Kind::Request | Kind::Response => later += 1,
            }
        }
    }
    eprintln!("NUMBERS strict mutations refused: {frozen} in frozen frames, {later} after Hello");
    // 8 outer objects with 1 key (8 each), and the body of `stopGracefully` with 3 (18).
    assert_eq!(frozen, 8 * 8 + 18);
    assert!(later > 3000, "only {later} mutations were run");
}

/// Every **lenient** object: an unknown key changes nothing at all. Everything else is refused
/// just like in a strict object.
#[test]
fn lenient_objects_ignore_unknown_keys_and_reject_everything_else() {
    let same = |kind, a: &str, b: &str| match kind {
        Kind::First => {
            let b = decode_first_frame(b.as_bytes());
            b.is_ok() && decode_first_frame(a.as_bytes()) == b
        }
        Kind::FirstReply => {
            let b = decode_first_reply(b.as_bytes());
            b.is_ok() && decode_first_reply(a.as_bytes()) == b
        }
        Kind::Request | Kind::Response => panic!("{kind:?} has no lenient object"),
    };
    let (mut documents, mut ignored, mut refused) = (0, 0, 0);
    for (kind, doc) in corpus() {
        let Some(lenient) = lenient_object(kind, &doc) else {
            continue;
        };
        documents += 1;
        for m in mutations(&doc).iter().filter(|m| m.object == lenient) {
            if !m.unknown_key {
                assert!(decodes(kind, &m.doc).is_err(), "{}: {}", m.label, m.doc);
                refused += 1;
                continue;
            }
            // Also with nested and repeated unknown values.
            for value in [
                "0",
                "null",
                r#"{"zz":[{"magic":1,"magic":2},[]],"requestId":null}"#,
                r#"1,"zz":"again","\u007az":{}"#,
            ] {
                let changed = m.doc.replacen(r#""zz":0"#, &format!(r#""zz":{value}"#), 1);
                assert!(same(kind, &doc, &changed), "{}: {changed}", m.label);
                ignored += 1;
            }
        }
    }
    eprintln!("NUMBERS lenient bodies: {documents}, ignored {ignored}, refused {refused}");
    assert_eq!((documents, ignored), (7, 7 * 2 * 4));
    // 1 array form per body, and 5 for each of the 4+2+5+3+6+3+1 known keys.
    assert_eq!(refused, 7 + 5 * 24);
}

/// Nothing may be accepted that serde's derive would take: a bare string for an enum, `null`
/// for a struct, a one-key map with a second key, an array for a struct.
#[test]
fn ambiguous_forms_are_rejected() {
    let bad_requests = [
        // enum as a bare string / unit-variant spelling
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":"snapshot"}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"snapshot":null}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"snapshot":[]}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"snapshot":{},"shutdown":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"snapshot":{},"snapshot":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"snapshot":{},"zz":0}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"zz":0,"snapshot":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":[]}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":null}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"Snapshot":{}}}"#,
        // struct as array
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"devicesList":[null,5]}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"emergencyUnlock":[4]}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"operationGet":["<REQ>"]}}"#,
        r#"["<REQ>","<INST>",{"snapshot":{}}]"#,
        // missing and null in place of a required value
        r#"{"id":"<REQ>","instanceId":"<INST>"}"#,
        r#"{"id":"<REQ>","instanceId":null,"cmd":{"snapshot":{}}}"#,
        r#"{"id":"<REQ>","cmd":{"snapshot":{}}}"#,
        r#"{"instanceId":"<INST>","cmd":{"snapshot":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"devicesList":{"limit":5}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"devicesList":{"after":null,"limit":null}}}"#,
        // a graceful shutdown can't be made a forced one
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"shutdown":{"force":true}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"shutdown":{"unsavedRevision":6}}}"#,
        // commands that are deliberately absent
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"externalAccess":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"setPath":{"path":"C:/"}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"roomCreate":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"processKill":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"updateCheck":{}}}"#,
        r#"{"id":"<REQ>","instanceId":"<INST>","cmd":{"quarantineLeave":{}}}"#,
    ];
    for d in bad_requests {
        assert!(decode_request(t(d).as_bytes()).is_err(), "{d}");
    }
    // The same for results: a one-key map with a second key
    let bad_results = [
        r#"{"ok":{"pairingRejected":{}},"error":{"code":"busy"}}"#,
        r#"{"error":{"code":"busy"},"ok":{"pairingRejected":{}}}"#,
        r#"{"ok":{"pairingRejected":{},"shutdown":{"lifecycle":"running","emergency":{"locked":false,"lockEpoch":0,"lockNumber":null,"persistence":null},"unsaved":{"revision":0,"count":0,"savingStopped":null,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":null,"observed":null},"adminChannel":{"problem":"none","restartAdvised":false,"lostInstances":0}}}}"#,
        r#"{"ok":{"pairingRejected":[]}}"#,
        r#"{"ok":"pairingRejected"}"#,
        r#"{"error":"busy"}"#,
        r#"{"error":{"code":"busy","message":"x"}}"#,
        r#"{}"#,
    ];
    for d in bad_results {
        assert!(decode_response(resp_doc(d).as_bytes()).is_err(), "{d}");
    }
}

#[test]
fn ids_must_be_canonical_lowercase_uuids() {
    let with_id = |id: &str| {
        t(&format!(
            r#"{{"id":"{id}","instanceId":"<INST>","cmd":{{"snapshot":{{}}}}}}"#
        ))
    };
    assert!(decode_request(with_id(REQ).as_bytes()).is_ok());
    assert!(decode_request(with_id("00000000-0000-0000-0000-000000000000").as_bytes()).is_ok());
    for bad in [
        "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaA",
        "aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa",
        "{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}",
        "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        " aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa ",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaaa",
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaag",
        "aaaaaaaaa-aaa-4aaa-8aaa-aaaaaaaaaaaa",
        "",
    ] {
        assert!(decode_request(with_id(bad).as_bytes()).is_err(), "{bad:?}");
    }
    assert!(
        decode_request(t(r#"{"id":5,"instanceId":"<INST>","cmd":{"snapshot":{}}}"#).as_bytes())
            .is_err()
    );
    assert!(RequestId::parse("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA").is_err());
    assert_eq!(RequestId::parse(REQ).unwrap().to_string(), REQ);
}

#[test]
fn integers_stay_within_2_pow_53() {
    let unlock = |n: &str| {
        req_doc(&format!(
            r#"{{"emergencyUnlock":{{"expectedLockEpoch":{n}}}}}"#
        ))
    };
    for ok in ["0", "1", "9007199254740991"] {
        assert!(decode_request(unlock(ok).as_bytes()).is_ok(), "{ok}");
    }
    for bad in [
        "9007199254740992",
        "18446744073709551615",
        "18446744073709551616",
        "-1",
        "-0",
        "1.0",
        "1.5",
        "1e3",
        "1E3",
        "0x10",
        "01",
        "+1",
        "\"4\"",
        "null",
        "true",
        "[4]",
        "NaN",
    ] {
        assert!(decode_request(unlock(bad).as_bytes()).is_err(), "{bad}");
    }
    assert_eq!(
        SafeU64::new(MAX_SAFE_INTEGER).unwrap().get(),
        (1u64 << 53) - 1
    );
    assert!(SafeU64::new(MAX_SAFE_INTEGER + 1).is_err());
    // the same limit in responses
    let r = |n: &str| {
        decode_response(
            resp_doc(&format!(r#"{{"ok":{{"lockApplied":{{"lockEpoch":{n},"lockNumber":"1","connectionsCut":0,"persistence":"pending"}}}}}}"#))
                .as_bytes(),
        )
        .is_ok()
    };
    assert!(r("9007199254740991"));
    assert!(!r("9007199254740992"));
    let seq = |n: &str| {
        decode_response(
            t(&format!(r#"{{"id":"<REQ>","instanceId":"<INST>","seq":{n},"result":{{"ok":{{"pairingRejected":{{}}}}}}}}"#))
                .as_bytes(),
        )
        .is_ok()
    };
    assert!(seq("9007199254740991"));
    assert!(!seq("9007199254740992"));
    // counts are u32
    let cut = |n: &str| {
        decode_response(
            resp_doc(&format!(r#"{{"ok":{{"lockApplied":{{"lockEpoch":1,"lockNumber":"1","connectionsCut":{n},"persistence":"pending"}}}}}}"#))
                .as_bytes(),
        )
        .is_ok()
    };
    assert!(cut("4294967295"));
    assert!(!cut("4294967296"));
}

#[test]
fn page_limits_at_the_boundary_and_one_past() {
    let dev = |n: &str| {
        req_doc(&format!(
            r#"{{"devicesList":{{"after":null,"limit":{n}}}}}"#
        ))
    };
    let aud = |n: &str| req_doc(&format!(r#"{{"auditList":{{"limit":{n}}}}}"#));
    for (ok, bad) in [("1", "0"), ("50", "51")] {
        assert!(decode_request(dev(ok).as_bytes()).is_ok(), "{ok}");
        assert!(decode_request(dev(bad).as_bytes()).is_err(), "{bad}");
    }
    for (ok, bad) in [("1", "0"), ("100", "101")] {
        assert!(decode_request(aud(ok).as_bytes()).is_ok(), "{ok}");
        assert!(decode_request(aud(bad).as_bytes()).is_err(), "{bad}");
    }
    for bad in [
        "256",
        "257",
        "65537",
        "-1",
        "1.0",
        "\"5\"",
        "4294967297",
        "300",
    ] {
        assert!(decode_request(dev(bad).as_bytes()).is_err(), "{bad}");
        assert!(decode_request(aud(bad).as_bytes()).is_err(), "{bad}");
    }
    assert!(PageLimit::<50>::new(50).is_ok() && PageLimit::<50>::new(51).is_err());
    assert!(PageLimit::<100>::new(0).is_err() && PageLimit::<100>::new(100).is_ok());
    assert!(PageLimit::<50>::new(257).is_err()); // must not wrap to a valid u8
}

fn approve_doc(sas: &str, fp: &str, name: &str, platform: &str) -> String {
    req_doc(&t(&format!(
        r#"{{"pairingApprove":{{"shown":{{"sessionId":"<SESS>","pairingId":"<PAIR>","sas":"{sas}","deviceSpkiFingerprint":"{fp}","deviceName":"{name}","platform":"{platform}"}}}}}}"#
    )))
}

#[test]
fn sas_is_exactly_six_ascii_digits() {
    assert!(decode_request(approve_doc("012345", FP, "Pixel", "android").as_bytes()).is_ok());
    for bad in [
        "01234",
        "0123456",
        "",
        "12345a",
        "12 456",
        " 12345",
        "12345 ",
        "-12345",
        "+12345",
        "1.2345",
        "０１２３４５",
        "١٢٣٤٥٦",
        "12345\\n",
    ] {
        assert!(
            decode_request(approve_doc(bad, FP, "Pixel", "android").as_bytes()).is_err(),
            "{bad}"
        );
    }
    for bad in ["012345", "null"] {
        let d = req_doc(&t(&format!(
            r#"{{"pairingApprove":{{"shown":{{"sessionId":"<SESS>","pairingId":"<PAIR>","sas":{bad},"deviceSpkiFingerprint":"<FP>","deviceName":"Pixel","platform":"android"}}}}}}"#
        )));
        assert!(decode_request(d.as_bytes()).is_err(), "{bad}");
    }
    assert!(Sas::new("123456").is_ok());
    assert!(Sas::new("12345").is_err());
    assert!(Sas::new("12345６").is_err());
}

#[test]
fn names_follow_the_text_rules_and_the_length_limit() {
    let name = |n: &str| decode_request(approve_doc("012345", FP, n, "android").as_bytes());
    for ok in [
        "Pixel",
        "내 폰",
        "a b",
        "O'Brien",
        "x{{{{{{{{{{{{{{{{{{{{{{{{",
        "quote\\\" and backslash\\\\",
        &"a".repeat(256),
        &"가".repeat(85),
    ] {
        assert!(name(ok).is_ok(), "{ok:?}");
    }
    for bad in [
        "".to_string(),
        "   ".to_string(),
        "a".repeat(257),
        "가".repeat(86),
        "a\u{202e}b".to_string(),
        "a\u{200b}b".to_string(),
        "a\u{feff}b".to_string(),
        "a\u{0007}b".to_string(),
        "a\\u0000b".to_string(),
        "a\\nb".to_string(),
        "\u{1F600}".to_string(),
        "폰 \u{1F4F1}".to_string(),
        "1\u{FE0F}\u{20E3}".to_string(),
        "a\u{2066}b".to_string(),
        "a\u{00ad}b".to_string(),
    ] {
        assert!(name(&bad).is_err(), "{bad:?}");
    }
    assert!(DisplayName::new("a".repeat(256)).is_ok());
    assert!(DisplayName::new("a".repeat(257)).is_err());
    // the same for the platform
    for bad in ["Android", "windows", "", "ios "] {
        assert!(
            decode_request(approve_doc("012345", FP, "Pixel", bad).as_bytes()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn shown_fingerprint_format() {
    for bad in [
        "sha256:",
        "sha256:abc",
        "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        "sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP=",
        "sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPR",
        "sha256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQQ",
    ] {
        assert!(
            decode_request(approve_doc("012345", bad, "Pixel", "android").as_bytes()).is_err(),
            "{bad}"
        );
    }
    for last in ["A", "E", "Q", "g", "w", "0", "4", "8"] {
        let fp = format!("sha256:{}{last}", &FP[7..FP.len() - 1]);
        assert!(
            decode_request(approve_doc("012345", &fp, "Pixel", "android").as_bytes()).is_ok(),
            "{last}"
        );
    }
    for last in ["B", "C", "R", "h", "x", "1", "9", "-", "_"] {
        let fp = format!("sha256:{}{last}", &FP[7..FP.len() - 1]);
        assert!(
            decode_request(approve_doc("012345", &fp, "Pixel", "android").as_bytes()).is_err(),
            "{last}"
        );
    }
}

// ---- documents -----------------------------------------------------------------------------

#[test]
fn document_level_checks() {
    let ok = req_doc(r#"{"snapshot":{}}"#);
    assert!(decode_request(ok.as_bytes()).is_ok());

    assert_eq!(decode_request(b""), Err(ProtoError::Empty));

    // BOM
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(ok.as_bytes());
    assert_eq!(decode_request(&bom), Err(ProtoError::Bom));
    assert_eq!(
        decode_first_frame(&[0xEF, 0xBB, 0xBF]),
        Err(ProtoError::Bom)
    );
    // UTF-16 BOMs are not UTF-8 at all
    assert_eq!(
        decode_request(&[0xFF, 0xFE, b'{', 0, b'}', 0]),
        Err(ProtoError::NotUtf8)
    );
    assert_eq!(
        decode_request(&[0xFE, 0xFF, 0, b'{', 0, b'}']),
        Err(ProtoError::NotUtf8)
    );

    // Invalid UTF-8 inside a string, outside a string, truncated and overlong sequences
    let mut inside = ok.clone().into_bytes();
    let pos = inside.windows(2).position(|w| w == b"\"i").unwrap();
    inside.insert(pos + 1, 0xFF);
    assert_eq!(decode_request(&inside), Err(ProtoError::NotUtf8));
    let mut outside = ok.clone().into_bytes();
    outside.insert(1, 0xC3);
    assert_eq!(decode_request(&outside), Err(ProtoError::NotUtf8));
    for bytes in [
        &[b'{', 0xC0, 0xAF, b'}'][..],
        &[b'{', 0xE2, 0x82, b'}'][..],
        &[b'{', 0xED, 0xA0, 0x80, b'}'][..], // encoded surrogate
        &[b'{', 0xF4, 0x90, 0x80, 0x80, b'}'][..], // above U+10FFFF
    ] {
        assert_eq!(decode_request(bytes), Err(ProtoError::NotUtf8));
    }
    // A lone surrogate escape is not accepted either.
    let lone = req_doc(r#"{"snapshot":{}}"#).replace(INST, "\\ud800");
    assert!(decode_request(lone.as_bytes()).is_err());

    // Trailing data
    for trailing in [" ", "\n", "\r\n", "x", "{}", "\0", ",", "}", "{\"a\":1}"] {
        let d = format!("{ok}{trailing}");
        assert_eq!(
            decode_request(d.as_bytes()),
            Err(ProtoError::TrailingData),
            "{trailing:?}"
        );
    }
    // Leading data / whitespace
    for leading in [" ", "\n", "x"] {
        let d = format!("{leading}{ok}");
        assert!(decode_request(d.as_bytes()).is_err(), "{leading:?}");
    }
    // Not an object
    for d in ["[]", "null", "5", "\"x\"", "true"] {
        assert_eq!(decode_request(d.as_bytes()), Err(ProtoError::Syntax), "{d}");
    }
    // Truncated
    assert!(decode_request(&ok.as_bytes()[..ok.len() - 1]).is_err());
    // Raw control characters in strings
    let ctl = ok.replace(INST, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb\u{1}b");
    assert!(decode_request(ctl.as_bytes()).is_err());
    // Whitespace between tokens is fine
    let spaced = ok.replace(',', " , ").replace(':', " : ");
    assert!(decode_request(spaced.as_bytes()).is_ok());
}

/// How deep objects and arrays nest. Only for documents without brackets in strings.
fn depth(doc: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0);
    for b in doc.bytes() {
        match b {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        max = max.max(depth);
    }
    max
}

#[test]
fn json_depth_10_is_accepted_and_11_is_not() {
    // The deepest real message: env 1, result 2, ok 3, operationDone 4, outcome 5, lockSave 6,
    // result 7, notSaved 8.
    let deepest = done_doc(
        r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"notSaved":{"reason":"closed"}}}}"#,
    );
    assert_eq!(depth(&deepest), 8);
    assert!(decode_response(deepest.as_bytes()).is_ok());
    // No message in the corpus is deeper.
    let mut deepest_seen = (0, String::new());
    for (_, doc) in corpus() {
        if depth(&doc) > deepest_seen.0 {
            deepest_seen = (depth(&doc), doc);
        }
    }
    eprintln!("NUMBERS deepest message: {deepest_seen:?}");
    assert_eq!(deepest_seen.0, 8);
    // At the limit, only the schema is wrong. One level more is refused for its depth, before
    // the schema is looked at.
    let ten = deepest.replace(r#""closed""#, r#"{"x":["closed"]}"#);
    assert_eq!(depth(&ten), 10);
    assert_eq!(decode_response(ten.as_bytes()), Err(ProtoError::Schema));
    for nested in [r#"{"x":[{"y":1}]}"#, r#"[[["x"]]]"#] {
        let eleven = deepest.replace(r#""closed""#, nested);
        assert_eq!(depth(&eleven), 11);
        assert_eq!(decode_response(eleven.as_bytes()), Err(ProtoError::TooDeep));
    }
    // Brackets inside strings do not count.
    let name = approve_doc("012345", FP, "{{{{{{{{{{{{[[[[[[[[[[[[", "android");
    assert!(decode_request(name.as_bytes()).is_ok());
    let escaped = approve_doc("012345", FP, "a\\\"{{{{{{{{{{{{{{{{{{{{", "android");
    assert!(decode_request(escaped.as_bytes()).is_ok());
    // A very deep document is refused without recursion trouble.
    let deep = format!("{}1{}", "{\"a\":".repeat(40_000), "}".repeat(40_000));
    assert!(deep.len() < MAX_RESPONSE_BYTES);
    assert_eq!(decode_response(deep.as_bytes()), Err(ProtoError::TooDeep));
    assert_eq!(decode_request(deep.as_bytes()), Err(ProtoError::TooLarge));
    let deep = format!("{}1{}", "{\"a\":".repeat(100), "}".repeat(100));
    assert!(deep.len() < MAX_REQUEST_BYTES);
    assert_eq!(decode_request(deep.as_bytes()), Err(ProtoError::TooDeep));
    assert_eq!(
        decode_first_frame(deep.as_bytes()),
        Err(ProtoError::TooDeep)
    );
    assert_eq!(decode_response(deep.as_bytes()), Err(ProtoError::TooDeep));
}

#[test]
fn document_size_limits_at_the_boundary_and_one_past() {
    // Padding inside the document is allowed whitespace.
    fn pad(doc: &str, total: usize) -> String {
        let extra = total - doc.len();
        doc.replacen(":{", &format!(":{}{{", " ".repeat(extra)), 1)
    }
    let req = req_doc(r#"{"snapshot":{}}"#);
    let at = pad(&req, MAX_REQUEST_BYTES);
    assert_eq!(at.len(), 4096);
    assert!(decode_request(at.as_bytes()).is_ok());
    let past = pad(&req, MAX_REQUEST_BYTES + 1);
    assert_eq!(past.len(), 4097);
    assert_eq!(decode_request(past.as_bytes()), Err(ProtoError::TooLarge));
    let first = t(FIRST_FRAMES[1].1);
    assert!(decode_first_frame(pad(&first, MAX_REQUEST_BYTES).as_bytes()).is_ok());
    assert_eq!(
        decode_first_frame(pad(&first, MAX_REQUEST_BYTES + 1).as_bytes()),
        Err(ProtoError::TooLarge)
    );

    let resp = ok_doc(r#"{"pairingRejected":{}}"#);
    let at = pad(&resp, MAX_RESPONSE_BYTES);
    assert_eq!(at.len(), 262_144);
    assert!(decode_response(at.as_bytes()).is_ok());
    let past = pad(&resp, MAX_RESPONSE_BYTES + 1);
    assert_eq!(decode_response(past.as_bytes()), Err(ProtoError::TooLarge));
    let reply = t(FIRST_REPLIES[4].1);
    assert!(decode_first_reply(pad(&reply, MAX_RESPONSE_BYTES).as_bytes()).is_ok());
    assert_eq!(
        decode_first_reply(pad(&reply, MAX_RESPONSE_BYTES + 1).as_bytes()),
        Err(ProtoError::TooLarge)
    );
    // The reply size does not apply to requests and the other way around.
    assert_eq!(
        decode_request(pad(&req_doc(r#"{"snapshot":{}}"#), 5000).as_bytes()),
        Err(ProtoError::TooLarge)
    );
    assert!(decode_response(pad(&resp, 5000).as_bytes()).is_ok());
}

#[test]
fn escaped_keys_and_values_are_decoded_before_they_are_compared() {
    // "id" written with an escape is the same key as "id".
    let doc = format!(r#"{{"\u0069d":"{REQ}","instanceId":"{INST}","cmd":{{"snapshot":{{}}}}}}"#);
    assert!(decode_request(doc.as_bytes()).is_ok());
    let dup = format!(
        r#"{{"id":"{REQ}","\u0069d":"{REQ}","instanceId":"{INST}","cmd":{{"snapshot":{{}}}}}}"#
    );
    assert!(decode_request(dup.as_bytes()).is_err());
    // an enum key written with an escape
    let doc = format!(r#"{{"id":"{REQ}","instanceId":"{INST}","cmd":{{"snap\u0073hot":{{}}}}}}"#);
    assert!(decode_request(doc.as_bytes()).is_ok());
    // an ID written with escapes is accepted only if it is canonical after decoding
    let doc = format!(
        r#"{{"id":"\u0061aaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","instanceId":"{INST}","cmd":{{"snapshot":{{}}}}}}"#
    );
    assert!(decode_request(doc.as_bytes()).is_ok());
}

// ---- outgoing values -----------------------------------------------------------------------

fn parse_snapshot() -> Snapshot {
    let r =
        decode_response(ok_doc(&t(&format!(r#"{{"snapshot":{SNAPSHOT}}}"#))).as_bytes()).unwrap();
    let CommandResult::Ok(OkResult::Snapshot(s)) = r.result else {
        panic!()
    };
    s
}

fn snapshot_response(s: Snapshot) -> Response {
    Response {
        id: Some(RequestId::parse(REQ).unwrap()),
        instance_id: InstanceId::parse(INST).unwrap(),
        seq: SafeU64::new(1).unwrap(),
        result: CommandResult::Ok(OkResult::Snapshot(s)),
    }
}

#[test]
fn outgoing_values_are_checked_like_incoming_ones() {
    // A valid one passes.
    assert!(encode_response(&snapshot_response(parse_snapshot())).is_ok());

    // Rules across fields: a SAS outside `pending`, a request outside the two phases.
    let mut s = parse_snapshot();
    s.pairing.as_mut().unwrap().phase = PairingPhase::Approving;
    assert!(encode_response(&snapshot_response(s)).is_err());
    let mut s = parse_snapshot();
    s.pairing.as_mut().unwrap().phase = PairingPhase::AwaitingReveal;
    assert!(encode_response(&snapshot_response(s)).is_err());
    let mut s = parse_snapshot();
    s.pairing.as_mut().unwrap().request.as_mut().unwrap().sas = None;
    assert!(encode_response(&snapshot_response(s)).is_err());
    let mut s = parse_snapshot();
    s.pairing.as_mut().unwrap().request = None;
    assert!(encode_response(&snapshot_response(s)).is_err());
    let mut s = parse_snapshot();
    s.connected_device_count = s.device_count + 1; // only odd, so it's sent
    assert!(encode_response(&snapshot_response(s)).is_ok());

    // A mode the daemon does not know can be read but never written.
    let mut s = parse_snapshot();
    s.mode = Mode::Unrecognized;
    assert_eq!(
        encode_response(&snapshot_response(s)).err(),
        Some(ProtoError::Unsendable)
    );

    // An accepted operation must be the request itself.
    let r = Response {
        id: Some(RequestId::parse(REQ).unwrap()),
        instance_id: InstanceId::parse(INST).unwrap(),
        seq: SafeU64::new(1).unwrap(),
        result: CommandResult::Ok(OkResult::Accepted(Accepted {
            operation_id: OperationId::parse(DEV).unwrap(),
        })),
    };
    assert!(encode_response(&r).is_err());

    // Values that can not be built: a name with a bidi override, a bad ID, a large integer.
    assert!(DisplayName::new("a\u{202e}").is_err());
    assert!(RequestId::parse("NOPE").is_err());
    assert!(SafeU64::new(u64::MAX).is_err());
    assert!(Version::new("").is_err());
    assert!(Fingerprint::new("sha256:short").is_err());
    assert!(Bounded::<u8, 2>::new(vec![1, 2, 3]).is_err());
    assert!(SupportedVersions::new(vec![]).is_err());

    // A client request is checked too.
    let shown = Shown {
        session_id: SessionId::parse(SESS).unwrap(),
        pairing_id: PairingId::parse(PAIR).unwrap(),
        sas: Sas::new("012345").unwrap(),
        device_spki_fingerprint: Fingerprint::new(FP).unwrap(),
        device_name: DisplayName::new("Pixel").unwrap(),
        platform: Platform::Android,
    };
    let request = Request {
        id: RequestId::parse(REQ).unwrap(),
        instance_id: InstanceId::parse(INST).unwrap(),
        cmd: Command::PairingApprove(PairingApprove { shown }),
    };
    assert!(encode_request(&request).is_ok());
}

// ---- sizes ---------------------------------------------------------------------------------

/// IDs, labels, numbers and the longest name that escapes to the most bytes (256 quotes become
/// 512 bytes) are all at their maximum.
#[test]
fn full_pages_of_the_longest_values_fit_the_response_limit() {
    const MAX_TIME: i64 = MAX_SAFE_INTEGER as i64;
    let longest = |last: usize| format!("{}{last:02}", "a".repeat(30));
    let ids: Vec<String> = (0..DEVICES_PAGE_MAX + 1).map(sendable_id).collect();
    let permissions: Vec<String> = (0..MAX_PERMISSIONS + 1).map(longest).collect();
    let (name, serial, platform) = ("\"".repeat(256), "ab".repeat(20), longest(0));
    let fingerprint = FP.to_owned();
    let records = ids.iter().map(|id| DeviceInput {
        device_id: id,
        name: &name,
        platform: &platform,
        serial: &serial,
        device_spki_fingerprint: Some(&fingerprint),
        registered_at: MAX_TIME,
        expires_at: MAX_TIME,
        revoked: Some(RevokedInput {
            at: MAX_TIME,
            save: SaveState::SavedRollbackProtectionBehind,
        }),
        permissions: permissions.iter().map(String::as_str).collect(),
        connection_count: usize::MAX,
        last_seen: None,
    });
    let mut page = DevicesPage::build(u64::MAX, records, None, limit(DEVICES_PAGE_MAX));
    assert!(page.next_after.is_some());
    page.omitted = u32::MAX;
    let mut items = page.items.into_vec();
    for device in &mut items {
        assert!(device.name.is_some() && device.serial.is_some());
        assert_eq!(device.permissions.as_slice().len(), MAX_PERMISSIONS);
        device.permissions_omitted = u32::MAX;
        device.hidden.count = SafeU64::new(MAX_SAFE_INTEGER).unwrap();
    }
    page.items = Bounded::new(items).unwrap();
    let mut r = response(CommandResult::Ok(OkResult::Devices(page)));
    r.seq = SafeU64::new(MAX_SAFE_INTEGER).unwrap();
    let frame = encode_response(&r).expect("a full page of worst-case devices must encode");
    eprintln!(
        "NUMBERS devices page: 50 rows, longest values: {} bytes of {} allowed ({} per row)",
        frame.len(),
        MAX_RESPONSE_BYTES,
        frame.len() / 50
    );
    assert!(frame.len() <= MAX_RESPONSE_BYTES / 2);
    assert!(decode_response(frame.as_bytes()).is_ok());

    let entries = (0..AUDIT_PAGE_MAX as u64).map(|i| AuditInput {
        seq: MAX_SAFE_INTEGER - i,
        at: MAX_TIME,
        event: Label::from_stored(&platform),
        device_id: Some(DEV),
    });
    let mut page = AuditPage::build(entries, limit(AUDIT_PAGE_MAX));
    assert_eq!(page.entries.as_slice().len(), AUDIT_PAGE_MAX);
    page.omitted = u32::MAX;
    let mut r = response(CommandResult::Ok(OkResult::Audit(page)));
    r.seq = SafeU64::new(MAX_SAFE_INTEGER).unwrap();
    let frame = encode_response(&r).unwrap();
    eprintln!(
        "NUMBERS audit page: 100 entries: {} bytes of {} allowed",
        frame.len(),
        MAX_RESPONSE_BYTES
    );
    assert!(frame.len() <= MAX_RESPONSE_BYTES / 2);
}

#[test]
fn worst_case_approval_request_fits_the_request_limit() {
    let shown = Shown {
        session_id: SessionId::parse(SESS).unwrap(),
        pairing_id: PairingId::parse(PAIR).unwrap(),
        sas: Sas::new("012345").unwrap(),
        device_spki_fingerprint: Fingerprint::new(FP).unwrap(),
        device_name: DisplayName::new("\\".repeat(256)).unwrap(),
        platform: Platform::Android,
    };
    let request = Request {
        id: RequestId::parse(REQ).unwrap(),
        instance_id: InstanceId::parse(INST).unwrap(),
        cmd: Command::PairingApprove(PairingApprove { shown }),
    };
    let frame = encode_request(&request).unwrap();
    eprintln!(
        "NUMBERS approve request with 256 escaped backslashes: {} bytes of {} allowed",
        frame.len(),
        MAX_REQUEST_BYTES
    );
    assert!(frame.len() < MAX_REQUEST_BYTES);

    // Worst snapshot: the longest escaped names in both places.
    let mut s = parse_snapshot();
    s.server_name = Some(DisplayName::new("\"".repeat(256)).unwrap());
    s.pairing
        .as_mut()
        .unwrap()
        .request
        .as_mut()
        .unwrap()
        .device_name = DisplayName::new("\"".repeat(256)).unwrap();
    let frame = encode_response(&snapshot_response(s)).unwrap();
    eprintln!(
        "NUMBERS snapshot with 2 x 256 escaped names: {} bytes",
        frame.len()
    );
    assert!(frame.len() <= MAX_RESPONSE_BYTES);
}

// ---- secrets in Debug and in errors -------------------------------------------------------

fn dump<T: std::fmt::Debug>(v: &T) -> String {
    format!("{v:?}|{v:#?}")
}

#[test]
fn sas_never_appears_in_debug_output() {
    let sas = Sas::new(SAS_MARK).unwrap();
    assert!(!dump(&sas).contains(SAS_MARK));
    let approve = decode_request(approve_doc(SAS_MARK, FP, "Pixel", "android").as_bytes()).unwrap();
    assert!(!dump(&approve).contains(SAS_MARK));
    assert!(!dump(&approve.cmd).contains(SAS_MARK));
    let Command::PairingApprove(a) = &approve.cmd else {
        panic!()
    };
    assert!(!dump(a).contains(SAS_MARK));
    assert!(!dump(&a.shown).contains(SAS_MARK));
    let snapshot = parse_snapshot();
    assert!(!dump(&snapshot).contains(SAS_MARK));
    let pairing = snapshot.pairing.as_ref().unwrap();
    assert!(!dump(pairing).contains(SAS_MARK));
    assert!(!dump(pairing.request.as_ref().unwrap()).contains(SAS_MARK));
    let response = snapshot_response(snapshot);
    assert!(!dump(&response).contains(SAS_MARK));
    assert!(!dump(&response.result).contains(SAS_MARK));
    let CommandResult::Ok(ok) = &response.result else {
        panic!()
    };
    assert!(!dump(ok).contains(SAS_MARK));
    // ... but they do carry it on the wire when asked to.
    assert!(
        encode_response(&response)
            .unwrap()
            .as_bytes()
            .windows(6)
            .any(|w| w == SAS_MARK.as_bytes())
    );
    // Options holding it
    assert!(!dump(&Some(sas.clone())).contains(SAS_MARK));
    assert!(!dump(&vec![sas]).contains(SAS_MARK));
}

#[test]
fn qr_token_never_appears_in_debug_output_and_only_in_the_qr_result() {
    let qr_doc = ok_doc(&t(
        r#"{"pairingQr":{"sessionId":"<SESS>","payload":{"v":1,"bridgeId":"<BRIDGE>","serverName":"거실 PC","endpoint":"wss://127.0.0.1:18443/ws","pairingEndpoint":"https://127.0.0.1:18444","serverKeyFingerprint":"<FP>","pairingToken":"<TOKEN>","expiresAt":"2026-12-01T00:02:00Z"}}}"#,
    ));
    let response = decode_response(qr_doc.as_bytes()).unwrap();
    assert!(!dump(&response).contains(TOKEN_MARK));
    assert!(!dump(&response).contains("127.0.0.1"));
    let CommandResult::Ok(OkResult::PairingQr(q)) = &response.result else {
        panic!()
    };
    assert!(!dump(q).contains(TOKEN_MARK));
    assert!(!dump(&q.payload).contains(TOKEN_MARK));
    assert!(!dump(&q.payload).contains("wss://"));
    assert_eq!(q.payload.pairing_token(), TOKEN_MARK);
    let frame = encode_response(&response).unwrap();
    assert!(!dump(&frame).contains(TOKEN_MARK));
    assert!(
        frame
            .as_bytes()
            .windows(TOKEN_MARK.len())
            .any(|w| w == TOKEN_MARK.as_bytes())
    );

    // No other message of the corpus carries the token, and none of them accepts a QR payload
    // in the wrong place.
    for (kind, doc) in corpus() {
        if doc.contains(r#""pairingQr":{"sessionId""#) && matches!(kind, Kind::Response) {
            continue;
        }
        assert!(!doc.contains(TOKEN_MARK), "{doc}");
    }
    let sneaky = ok_doc(&t(
        r#"{"pairingStarted":{"sessionId":"<SESS>","payload":{"pairingToken":"<TOKEN>"}}}"#,
    ));
    assert!(decode_response(sneaky.as_bytes()).is_err());
    let sneaky = done_doc(&t(
        r#"{"pairingStarted":{"sessionId":"<SESS>","token":"<TOKEN>"}}"#,
    ));
    assert!(decode_response(sneaky.as_bytes()).is_err());
    let sneaky = ok_doc(&t(r#"{"snapshot":{"payload":{"pairingToken":"<TOKEN>"}}}"#));
    assert!(decode_response(sneaky.as_bytes()).is_err());
}

#[test]
fn errors_never_contain_received_text() {
    let mark = "SECRETMARKER31337";
    let mut bad_docs: Vec<String> = Vec::new();
    for (_, doc) in corpus() {
        // Put the marker into keys and values at every level.
        bad_docs.push(doc.replacen(":{", &format!(":{{\"{mark}\":1,"), 1));
        bad_docs.push(doc.replacen("\"", &format!("\"{mark}"), 2));
        bad_docs.push(doc.replacen(":\"", &format!(":\"{mark}"), 1));
        bad_docs.push(doc.replacen(":{", &format!(":{{\"{mark}\":{{}},\"{mark}\":2,"), 1));
        bad_docs.push(format!("{doc}{mark}"));
        bad_docs.push(format!("{mark}{doc}"));
    }
    bad_docs.push(format!("{{\"{mark}\":{mark}}}"));
    bad_docs.push(format!("{{\"{mark}\":\"{mark}\""));
    bad_docs.push(format!("[\"{mark}\"]"));
    bad_docs.push(format!("\"{mark}\""));
    bad_docs.push(format!("{{\"{mark}\":\"{}\"}}", "\u{ff}"));
    let mut errors = 0;
    for doc in &bad_docs {
        let bytes = doc.as_bytes();
        let results = [
            decode_request(bytes).err(),
            decode_first_frame(bytes).err(),
            decode_response(bytes).err(),
            decode_first_reply(bytes).err(),
        ];
        for e in results.into_iter().flatten() {
            errors += 1;
            let text = format!("{e} {e:?} {e:#?}");
            assert!(!text.contains(mark), "{text}");
            assert!(
                !text.contains(SAS_MARK) && !text.contains(TOKEN_MARK),
                "{text}"
            );
        }
    }
    assert!(errors > 1000);
    // the fixed codes the callers will see
    let codes: std::collections::BTreeSet<String> = bad_docs
        .iter()
        .filter_map(|d| decode_response(d.as_bytes()).err())
        .map(|e| format!("{e}"))
        .collect();
    eprintln!("NUMBERS error texts seen: {codes:?}");
    assert!(codes.len() < 12);

    // Marker values in the SAS and the QR token fields.
    let bad_sas = approve_doc("98765x", FP, "Pixel", "android");
    let e = decode_request(bad_sas.as_bytes()).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("98765x"));
    let bad_qr = ok_doc(&t(
        r#"{"pairingQr":{"sessionId":"<SESS>","payload":{"v":1,"bridgeId":"<BRIDGE>","serverName":"x","endpoint":"e","pairingEndpoint":"e","serverKeyFingerprint":"<FP>","pairingToken":"TOKENMARKER with space","expiresAt":"t"}}}"#,
    ));
    let e = decode_response(bad_qr.as_bytes()).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("TOKENMARKER"));
}

#[test]
fn no_other_command_takes_the_arguments_of_a_forced_shutdown() {
    // Every command that decodes, by name. Adding one fails to compile here (no wildcard), so
    // it can't go unnoticed.
    for (name, cmd) in commands() {
        let known = match decode_request(req_doc(&cmd).as_bytes()).unwrap().cmd {
            Command::Snapshot(_) => "snapshot",
            Command::DevicesList(_) => "devicesList",
            Command::AuditList(_) => "auditList",
            Command::OperationGet(_) => "operationGet",
            Command::PairingStart(_) => "pairingStart",
            Command::PairingQr(_) => "pairingQr",
            Command::PairingCancel(_) => "pairingCancel",
            Command::PairingApprove(_) => "pairingApprove",
            Command::PairingReject(_) => "pairingReject",
            Command::DeviceRevoke(_) => "deviceRevoke",
            Command::EmergencyLock(_) => "emergencyLock",
            Command::EmergencyUnlock(_) => "emergencyUnlock",
            Command::Shutdown(_) => "shutdown",
            Command::ShutdownForce(_) => "shutdownForce",
            Command::ShutdownAbandon(_) => "shutdownAbandon",
            Command::ProfilesList(_) => "profilesList",
            Command::ProfileCreate(_) => "profileCreate",
            Command::ProfileUpdate(_) => "profileUpdate",
            Command::ProfileDisable(_) => "profileDisable",
            Command::SshKeysList(_) => "sshKeysList",
            Command::SshKeyImport(_) => "sshKeyImport",
            Command::SshKeyRemove(_) => "sshKeyRemove",
            Command::HostKeysList(_) => "hostKeysList",
            Command::HostKeyApprove(_) => "hostKeyApprove",
            Command::HostKeyForget(_) => "hostKeyForget",
            Command::ApprovalKeysList(_) => "approvalKeysList",
            Command::ApprovalKeyApprove(_) => "approvalKeyApprove",
            Command::ApprovalKeyRevoke(_) => "approvalKeyRevoke",
            Command::RoomsList(_) => "roomsList",
            Command::RoomRemove(_) => "roomRemove",
            Command::NetworkGet(_) => "networkGet",
            Command::NetworkSet(_) => "networkSet",
            Command::DevicePermissionSet(_) => "devicePermissionSet",
            Command::ExecProfilesList(_) => "execProfilesList",
            Command::ExecProfileCreate(_) => "execProfileCreate",
            Command::ExecProfileUpdate(_) => "execProfileUpdate",
            Command::ExecProfileReapprove(_) => "execProfileReapprove",
            Command::ExecProfileDisable(_) => "execProfileDisable",
            Command::ExecProfileCwdLabelsSet(_) => "execProfileCwdLabelsSet",
            Command::SshKeyReplace(_) => "sshKeyReplace",
            Command::PcActivity(_) => "pcActivity",
            Command::CliSessionsEndAll(_) => "cliSessionsEndAll",
            Command::RetentionGet(_) => "retentionGet",
            Command::RetentionSet(_) => "retentionSet",
            Command::HistoryClear(_) => "historyClear",
            Command::ServerKeysGet(_) => "serverKeysGet",
            Command::ServerCertRenew(_) => "serverCertRenew",
            Command::ServerKeyPrepare(_) => "serverKeyPrepare",
            Command::ServerKeyCancel(_) => "serverKeyCancel",
            Command::ServerKeyActivate(_) => "serverKeyActivate",
            Command::DeviceCaReset(_) => "deviceCaReset",
            Command::ProfileSensitiveSet(_) => "profileSensitiveSet",
            Command::BackupCreate(_) => "backupCreate",
            Command::BackupInspect(_) => "backupInspect",
            Command::BackupRestore(_) => "backupRestore",
            Command::AiSettingsGet(_) => "aiSettingsGet",
            Command::AiSettingsSet(_) => "aiSettingsSet",
            Command::ExecProfileAgentSet(_) => "execProfileAgentSet",
            Command::ExecProfileModelSet(_) => "execProfileModelSet",
            Command::AiModelCatalogGet(_) => "aiModelCatalogGet",
            Command::AiAgentIconSet(_) => "aiAgentIconSet",
            Command::AiAgentIconClear(_) => "aiAgentIconClear",
            Command::AiParticipantsList(_) => "aiParticipantsList",
            Command::AiProjectsList(_) => "aiProjectsList",
            Command::McpStatus(_) => "mcpStatus",
            Command::McpFeatureSet(_) => "mcpFeatureSet",
            Command::McpPortSet(_) => "mcpPortSet",
            Command::CliVerifiedSet(_) => "cliVerifiedSet",
            Command::CliVerifiedRemove(_) => "cliVerifiedRemove",
            Command::McpDetect(_) => "mcpDetect",
            Command::McpPreview(_) => "mcpPreview",
            Command::McpApply(_) => "mcpApply",
            Command::McpRemove(_) => "mcpRemove",
            Command::McpRestore(_) => "mcpRestore",
            Command::McpStaticTokenIssue(_) => "mcpStaticTokenIssue",
            Command::McpStaticTokenRevoke(_) => "mcpStaticTokenRevoke",
            Command::ScheduleList(_) => "scheduleList",
            Command::SchedulePause(_) => "schedulePause",
            Command::ScheduleResume(_) => "scheduleResume",
            Command::ScheduleDelete(_) => "scheduleDelete",
            Command::BrowserSiteList(_) => "browserSiteList",
            Command::BrowserSiteAdd(_) => "browserSiteAdd",
            Command::BrowserSiteEdit(_) => "browserSiteEdit",
            Command::BrowserSiteRemove(_) => "browserSiteRemove",
            Command::BrowserApprovalRevoke(_) => "browserApprovalRevoke",
            Command::DesktopVmGet(_) => "desktopVmGet",
            Command::DesktopVmSet(_) => "desktopVmSet",
        };
        assert_eq!(known, name);
        // With any other spelling, or with the arguments of a forced stop, it doesn't decode.
        for forced in ["Forced", "Now", "force", "Forcefully"] {
            let doc = req_doc(&cmd.replacen(name, &format!("{name}{forced}"), 1));
            assert!(decode_request(doc.as_bytes()).is_err(), "{doc}");
        }
        let body = format!(r#"{{"{name}":{{"#);
        for extra in [r#""force":true"#, r#""unsavedRevision":6"#] {
            let comma = if cmd.contains(&format!("{body}}}")) {
                ""
            } else {
                ","
            };
            let doc = req_doc(&cmd.replacen(&body, &format!("{body}{extra}{comma}"), 1));
            let parsed = decode_request(doc.as_bytes());
            assert_eq!(parsed.err(), Some(ProtoError::Schema), "{doc}");
        }
    }
    assert_eq!(ProtocolVersion::V1.get(), 1);
}

#[test]
fn constants() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(MAGIC, "agettalk-admin");
    assert_eq!(MAX_JSON_DEPTH, 10);
    assert_eq!(MAX_REQUEST_BYTES, 4096);
    assert_eq!(MAX_RESPONSE_BYTES, 256 * 1024);
}

// ---- unusual but real data (appendix A1) -----------------------------------------------------

fn response(result: CommandResult) -> Response {
    Response {
        id: Some(RequestId::parse(REQ).unwrap()),
        instance_id: InstanceId::parse(INST).unwrap(),
        seq: SafeU64::new(42).unwrap(),
        result,
    }
}

/// Sends a result and reads it back, as a client would.
fn over_the_wire(result: OkResult) -> OkResult {
    let frame = encode_response(&response(CommandResult::Ok(result))).unwrap();
    match decode_response(frame.as_bytes()).unwrap().result {
        CommandResult::Ok(ok) => ok,
        other => panic!("{other:?}"),
    }
}

fn devices_over_the_wire(page: DevicesPage) -> DevicesPage {
    match over_the_wire(OkResult::Devices(page)) {
        OkResult::Devices(page) => page,
        other => panic!("{other:?}"),
    }
}

fn record(device_id: &str) -> DeviceInput<'_> {
    DeviceInput {
        device_id,
        name: "Pixel",
        platform: "android",
        serial: "0a1b2c",
        device_spki_fingerprint: Some(FP),
        registered_at: 1_700_000_000,
        expires_at: 1_800_000_000,
        revoked: None,
        permissions: vec!["room.read", "room.write", "room.approve"],
        connection_count: 1,
        last_seen: None,
    }
}

fn limit<const MAX: usize>(n: usize) -> PageLimit<MAX> {
    PageLimit::new(n).unwrap()
}

/// Each unusual record must be sent with its neighbours, and must not change them.
fn unusual_row<'a>(edit: impl FnOnce(&mut DeviceInput<'a>)) -> Device {
    let mut unusual = record(DEV);
    edit(&mut unusual);
    let page = DevicesPage::build(9, [unusual, record(DEV_LOW)], None, limit(50));
    let page = devices_over_the_wire(page);
    assert_eq!((page.omitted, page.next_after), (0, None));
    let mut items = page.items.into_vec();
    assert_eq!(items.len(), 2);
    let device = items.pop().unwrap();
    let normal = items.pop().unwrap();
    assert_eq!(normal.device_id.to_string(), DEV_LOW);
    assert_eq!(normal.name.unwrap().as_str(), "Pixel");
    assert!(matches!(normal.revocation, Revocation::NotRevoked(_)));
    // Its ID is there, so it can be revoked.
    assert_eq!(device.device_id.to_string(), DEV);
    device
}

#[test]
fn a_normal_record_is_sent_unchanged() {
    let device = unusual_row(|_| {});
    assert_eq!(device.name.as_ref().unwrap().as_str(), "Pixel");
    assert_eq!(device.platform.known(), Some(Platform::Android));
    assert_eq!(device.serial.as_ref().unwrap().as_str(), "0a1b2c");
    assert_eq!(device.registered_at.seconds(), Some(1_700_000_000));
    assert_eq!(device.expires_at.seconds(), Some(1_800_000_000));
    assert!(!device.is_revoked());
    let known: Vec<_> = device
        .permissions
        .as_slice()
        .iter()
        .map(Label::known)
        .collect();
    assert_eq!(
        known,
        [
            Some(Permission::RoomApprove),
            Some(Permission::RoomRead),
            Some(Permission::RoomWrite)
        ]
    );
    assert_eq!(
        (device.permissions_omitted, device.connection_count),
        (0, 1)
    );
}

#[test]
fn a_name_that_breaks_the_rules_becomes_null() {
    let long = "a".repeat(257);
    for name in ["", "   ", "\u{202e}abc", "폰 \u{1F4F1}", "a\nb", &long] {
        assert_eq!(unusual_row(|d| d.name = name).name, None, "{name:?}");
    }
}

#[test]
fn a_serial_that_breaks_the_rules_becomes_null() {
    let long = "ab".repeat(21);
    for serial in ["", "0A", "abc", "not hex", &long] {
        assert_eq!(
            unusual_row(|d| d.serial = serial).serial,
            None,
            "{serial:?}"
        );
    }
}

#[test]
fn unrecognized_platforms_are_sent_but_never_look_known() {
    let long = "a".repeat(33);
    for platform in [
        "windows",
        "Android",
        "android ",
        " ios",
        "",
        "unrecognized",
        "안드로이드",
        "a\"b",
        &long,
    ] {
        let label = unusual_row(|d| d.platform = platform).platform;
        assert_eq!(label.known(), None, "{platform:?}");
    }
    assert_eq!(
        unusual_row(|d| d.platform = "ios").platform.known(),
        Some(Platform::Ios)
    );
}

#[test]
fn unrecognized_permissions_are_sent_or_counted_but_never_look_known() {
    let device = unusual_row(|d| {
        d.permissions = vec![
            "room.write",
            "room.admin",
            "Room.Read",
            "",
            "방.read",
            "room.read ",
        ]
    });
    let known: Vec<_> = device
        .permissions
        .as_slice()
        .iter()
        .map(Label::known)
        .collect();
    // Sorted by text: Room.Read, room.admin, room.write. The other three can't be sent.
    assert_eq!(known, [None, None, Some(Permission::RoomWrite)]);
    assert_eq!(device.permissions_omitted, 3);

    // More than the limit: known ones are never left out, wherever they sort.
    let many: Vec<String> = (0..40).map(|i| format!("aaa.{i:02}")).collect();
    let device = unusual_row(|d| {
        d.permissions = many.iter().map(String::as_str).collect();
        d.permissions
            .extend(Permission::ALL.iter().map(|p| p.as_str()));
        d.permissions.push("room.read"); // a duplicate isn't another permission
    });
    assert_eq!(device.permissions.as_slice().len(), MAX_PERMISSIONS);
    assert_eq!(
        device.permissions_omitted as usize,
        40 + Permission::ALL.len() - MAX_PERMISSIONS
    );
    for known in Permission::ALL {
        let label = Label::from(*known);
        assert!(device.permissions.as_slice().contains(&label), "{known:?}");
    }
}

#[test]
fn times_out_of_order_are_sent_unchanged() {
    let device = unusual_row(|d| {
        d.registered_at = 2_000;
        d.expires_at = 1_000;
        d.revoked = Some(RevokedInput {
            at: 500,
            save: SaveState::Saved,
        });
    });
    assert_eq!(device.registered_at.seconds(), Some(2_000));
    assert_eq!(device.expires_at.seconds(), Some(1_000));
    let Revocation::Revoked(revoked) = device.revocation else {
        panic!()
    };
    assert_eq!(revoked.at.seconds(), Some(500));
}

#[test]
fn times_that_cannot_be_sent_become_null_not_zero() {
    let max = MAX_SAFE_INTEGER as i64;
    for (stored, sent) in [
        (i64::MIN, None),
        (-1, None),
        (0, Some(0)),
        (max, Some(MAX_SAFE_INTEGER)),
        (max + 1, None),
        (i64::MAX, None),
    ] {
        let device = unusual_row(|d| {
            d.registered_at = stored;
            d.expires_at = stored;
        });
        assert_eq!(device.registered_at.seconds(), sent, "{stored}");
        assert_eq!(device.expires_at.seconds(), sent, "{stored}");
        assert!(!device.is_revoked(), "{stored}");
    }
}

/// Design admin-gui.md section 3.3: the device key fingerprint is in every device entry, as a
/// fingerprint or `null`, and strict on the wire.
#[test]
fn device_fingerprint_is_sent_or_null_and_strict() {
    let sent = unusual_row(|_| {});
    assert_eq!(
        sent.device_spki_fingerprint.as_ref().map(|f| f.as_str()),
        Some(FP)
    );
    // Not kept, or not a valid fingerprint: `null`, and the rest of the row stays.
    for stored in [None, Some(""), Some("sha256:short"), Some("md5:AAAA")] {
        let device = unusual_row(|d| d.device_spki_fingerprint = stored);
        assert_eq!(device.device_spki_fingerprint, None, "{stored:?}");
        assert_eq!(device.device_id.to_string(), DEV, "{stored:?}");
    }
    let row = |value: &str| {
        let row = t(DEVICE).replace(&format!(r#""deviceSpkiFingerprint":"{FP}""#), value);
        let doc = format!(
            r#"{{"devices":{{"devicesRevision":1,"items":[{row}],"omitted":0,"nextAfter":null}}}}"#
        );
        decode_response(ok_doc(&doc).as_bytes())
    };
    let null = row(r#""deviceSpkiFingerprint":null"#).unwrap();
    let CommandResult::Ok(OkResult::Devices(page)) = null.result else {
        panic!()
    };
    assert_eq!(page.items.as_slice()[0].device_spki_fingerprint, None);
    for bad in [
        // Missing: an older daemon's entry isn't taken as "unknown".
        "",
        r#""deviceSpkiFingerprint":"sha256:short""#,
        r#""deviceSpkiFingerprint":1"#,
        r#""deviceSpkiFingerprint":{}"#,
    ] {
        let doc = if bad.is_empty() {
            let row = t(DEVICE).replace(&format!(r#""deviceSpkiFingerprint":"{FP}","#), "");
            let doc = format!(
                r#"{{"devices":{{"devicesRevision":1,"items":[{row}],"omitted":0,"nextAfter":null}}}}"#
            );
            decode_response(ok_doc(&doc).as_bytes())
        } else {
            row(bad)
        };
        assert!(doc.is_err(), "accepted {bad:?}");
    }
}

#[test]
fn a_revoked_device_with_a_null_time_is_still_revoked() {
    for at in [i64::MIN, -1, i64::MAX] {
        for &save in SaveState::ALL {
            let device = unusual_row(|d| d.revoked = Some(RevokedInput { at, save }));
            assert!(device.is_revoked(), "{at} {save:?}");
            let Revocation::Revoked(revoked) = device.revocation else {
                panic!("{at} {save:?}")
            };
            assert_eq!((revoked.at.seconds(), revoked.save), (None, save));
        }
    }
    // On the wire, the state is required and can't be null.
    let row = |revocation: &str| {
        let row = t(DEVICE).replace(r#"{"notRevoked":{}}"#, revocation);
        let doc = format!(
            r#"{{"devices":{{"devicesRevision":1,"items":[{row}],"omitted":0,"nextAfter":null}}}}"#
        );
        decode_response(ok_doc(&doc).as_bytes())
    };
    let parsed = row(r#"{"revoked":{"at":null,"save":"saved"}}"#).unwrap();
    let CommandResult::Ok(OkResult::Devices(page)) = parsed.result else {
        panic!()
    };
    assert!(page.items.as_slice()[0].is_revoked());
    for bad in [
        "null",
        "{}",
        "false",
        r#"{"revoked":{}}"#,
        r#"{"revoked":null}"#,
        r#"{"revoked":{"at":null}}"#,
        r#"{"revoked":{"at":null,"save":null}}"#,
        r#"{"notRevoked":{"at":5,"save":"saved"}}"#,
        r#"{"notRevoked":{},"revoked":{"at":5,"save":"saved"}}"#,
        r#"{"somethingNew":{}}"#,
    ] {
        assert!(row(bad).is_err(), "{bad}");
    }
}

/// Asks for pages like a client, until the last one. Fails if paging doesn't end.
fn all_pages(records: &[String], size: usize) -> (Vec<String>, Vec<DevicesPage>) {
    let mut ids = Vec::new();
    let mut pages = Vec::new();
    let mut after = None;
    loop {
        // In reverse: the order of the records must not matter.
        let input = records.iter().rev().map(|id| record(id));
        let page = DevicesPage::build(9, input, after, limit(size));
        let page = devices_over_the_wire(page);
        page.check_follows(after).unwrap();
        assert!(page.items.as_slice().len() <= size);
        ids.extend(
            page.items
                .as_slice()
                .iter()
                .map(|d| d.device_id.to_string()),
        );
        assert!(page.next_after.is_none() || page.next_after > after);
        after = page.next_after;
        pages.push(page);
        assert!(pages.len() <= records.len() + 1, "paging doesn't end");
        if after.is_none() {
            return (ids, pages);
        }
    }
}

fn sendable_id(i: usize) -> String {
    format!("{i:08x}-0000-4000-8000-000000000000")
}

#[test]
fn paging_skips_no_valid_device_and_ends_when_rows_are_omitted() {
    // IDs that can't be sent, between, before and after the others when sorted as text.
    let valid: Vec<String> = (0..7).map(sendable_id).collect();
    let mut records = vec![
        String::new(),
        "00000002-0000-4000-8000".to_owned(),
        "00000003-0000-4000-8000-00000000000G".to_owned(),
        "00000004000040008000000000000000".to_owned(),
        "zzz".to_owned(),
        "기기".to_owned(),
        "AAAAAAAA-0000-4000-8000-000000000000".to_owned(),
    ];
    records.extend(valid.iter().cloned());
    for size in 1..=8 {
        let (ids, pages) = all_pages(&records, size);
        assert_eq!(ids, valid, "page size {size}");
        assert_eq!(pages.len(), valid.len().div_ceil(size), "page size {size}");
        for page in pages {
            assert_eq!(page.omitted, 7, "every page warns about the whole list");
        }
    }
}

#[test]
fn paging_when_every_row_is_omitted() {
    // More bad rows than a page holds: one empty last page, not endless empty ones.
    let bad: Vec<String> = (0..120).map(|i| format!("device-{i}")).collect();
    for size in [1, 50] {
        let (ids, pages) = all_pages(&bad, size);
        assert!(ids.is_empty());
        assert_eq!(pages.len(), 1);
        assert_eq!((pages[0].omitted, pages[0].next_after), (120, None));
    }
    // Enough to fill whole pages in front of the only valid one.
    let mut records = bad;
    records.push(DEV.to_owned());
    let (ids, pages) = all_pages(&records, 1);
    assert_eq!((ids, pages.len()), (vec![DEV.to_owned()], 1));

    // Nothing after the cursor, or the cursor's device is gone.
    let after = Some(DeviceId::parse(DEV).unwrap());
    let page = DevicesPage::build(9, [record(DEV), record(DEV_LOW)], after, limit(1));
    assert!(page.items.as_slice().is_empty() && page.next_after.is_none());
    let after = Some(DeviceId::parse(&sendable_id(1)).unwrap());
    let (first, last) = (sendable_id(0), sendable_id(2));
    let page = DevicesPage::build(9, [record(&first), record(&last)], after, limit(1));
    assert_eq!(page.items.as_slice()[0].device_id.to_string(), last);

    // A page that goes back or stays is caught, and an empty page can't have a cursor.
    let again = DevicesPage::build(9, [record(DEV_LOW)], None, limit(1));
    assert!(again.check_follows(None).is_ok());
    for at in [DEV_LOW, DEV] {
        let after = Some(DeviceId::parse(at).unwrap());
        assert!(again.check_follows(after).is_err(), "{at}");
    }
    let empty = format!(
        r#"{{"devices":{{"devicesRevision":1,"items":[],"omitted":5,"nextAfter":"{DEV}"}}}}"#
    );
    assert!(decode_response(ok_doc(&empty).as_bytes()).is_err());

    // The same ID twice can't hide the list either.
    let page = DevicesPage::build(9, [record(DEV), record(DEV)], None, limit(50));
    let page = devices_over_the_wire(page);
    assert_eq!((page.items.as_slice().len(), page.omitted), (1, 1));
}

#[test]
fn unusual_audit_entries_are_sent_or_counted() {
    let entry = |seq, at, event, device_id| AuditInput {
        seq,
        at,
        event,
        device_id,
    };
    let revoked = || Label::from(AuditEvent::DeviceRevoked);
    let audit = |entries: Vec<AuditInput<'_>>, size| match over_the_wire(OkResult::Audit(
        AuditPage::build(entries, limit(size)),
    )) {
        OkResult::Audit(page) => page,
        other => panic!("{other:?}"),
    };
    let page = audit(
        vec![
            // Oldest first, and the time goes backwards.
            entry(1, 900, revoked(), Some(DEV)),
            entry(2, 100, revoked(), None),
            entry(3, -5, Label::from_stored("deviceRenamed"), Some("old-id")),
            entry(4, i64::MAX, Label::from_stored("이벤트"), Some("")),
        ],
        100,
    );
    assert_eq!(page.omitted, 0);
    let rows: Vec<_> = page
        .entries
        .as_slice()
        .iter()
        .map(|e| {
            let device = match &e.device {
                AuditDevice::None(_) => "none".to_owned(),
                AuditDevice::Device(d) => d.device_id.to_string(),
                AuditDevice::Unrecognized(_) => "unrecognized".to_owned(),
            };
            (e.seq.get(), e.at.seconds(), e.event.known(), device)
        })
        .collect();
    let known = Some(AuditEvent::DeviceRevoked);
    assert_eq!(
        rows,
        [
            (4, None, None, "unrecognized".to_owned()),
            (3, None, None, "unrecognized".to_owned()),
            (2, Some(100), known, "none".to_owned()),
            (1, Some(900), known, DEV.to_owned()),
        ]
    );

    // Entries that can't be sent are counted, and never replace ones that can.
    let too_big = |n| entry(MAX_SAFE_INTEGER + n, 1, revoked(), None);
    let page = audit(
        vec![
            too_big(1),
            entry(7, 1, revoked(), None),
            entry(7, 2, revoked(), None),
            entry(8, 1, revoked(), None),
            too_big(2),
        ],
        2,
    );
    let seqs: Vec<_> = page
        .entries
        .as_slice()
        .iter()
        .map(|e| e.seq.get())
        .collect();
    // Two entries share `seq` 7: nobody can tell which is right, so neither is sent, and both
    // are counted (see `a_shared_audit_seq_omits_every_entry_that_has_it`).
    assert_eq!((seqs, page.omitted), (vec![8], 4));
    // Every entry omitted.
    let page = audit(vec![too_big(1), too_big(2)], 2);
    assert_eq!((page.entries.as_slice().len(), page.omitted), (0, 2));
}

fn snapshot_input() -> SnapshotInput<'static> {
    SnapshotInput {
        lifecycle: Lifecycle::Running,
        mode: Mode::Normal,
        server_name: "거실 PC",
        service_addr: Some("127.0.0.1:18443".parse().unwrap()),
        server_key_fingerprint: FP,
        server_cert: None,
        first_run: false,
        pairing: None,
        device_count: 2,
        connected_device_count: 1,
        devices_revision: 9,
        unsaved: unsaved_input(),
    }
}

fn pairing_input(phase: PairingPhase, sas: Option<&'static str>) -> PairingInput<'static> {
    PairingInput {
        session_id: SessionId::parse(SESS).unwrap(),
        phase,
        remaining_ms: 71_000,
        request: Some(PairingRequestInput {
            pairing_id: PAIR,
            device_name: "Pixel",
            platform: "android",
            device_spki_fingerprint: FP,
            sas,
        }),
    }
}

/// The lock state must be in every snapshot, whatever the rest looks like.
#[test]
fn no_snapshot_field_can_hide_the_lock_state() {
    let full = |input: &SnapshotInput<'_>| match over_the_wire(OkResult::snapshot(input)) {
        OkResult::Snapshot(s) => {
            assert!(s.lock().locked);
            s
        }
        other => panic!("{other:?}"),
    };
    // Exactly the literal from the design.
    let mut input = snapshot_input();
    input.pairing = Some(pairing_input(PairingPhase::Pending, Some(SAS_MARK)));
    let sent = encode_response(&response(CommandResult::Ok(
        OkResult::snapshot_with_channel(&input, NO_PROBLEM),
    )))
    .unwrap();
    let literal = ok_doc(&t(&format!(r#"{{"snapshot":{SNAPSHOT}}}"#)));
    assert_eq!(std::str::from_utf8(sent.as_bytes()).unwrap(), literal);

    // Values that can't be shown become null, and counts don't have to agree.
    let mut input = snapshot_input();
    input.server_name = "\u{202e}";
    input.service_addr = None;
    input.server_key_fingerprint = "md5:nope";
    input.connected_device_count = 3;
    input.device_count = 0;
    let s = full(&input);
    assert!(s.server_name.is_none() && s.service_addr.is_none());
    assert!(s.server_key_fingerprint.is_none());
    assert_eq!((s.device_count, s.connected_device_count), (0, 3));
    // Every kind of socket address can be sent.
    for addr in [
        "0.0.0.0:0",
        "[::1]:1",
        "[::ffff:1.2.3.4]:5",
        "[fe80::1%7]:65535",
    ] {
        let addr = addr.parse().unwrap();
        let mut input = snapshot_input();
        input.service_addr = Some(addr);
        assert_eq!(full(&input).service_addr.unwrap().get(), addr);
    }
    let mut input = snapshot_input();
    input.device_count = usize::MAX;
    input.devices_revision = u64::MAX;
    input.unsaved.lock.epoch = u64::MAX;
    input.unsaved.lock.number = u64::MAX;
    let lock = full(&input).lock();
    assert_eq!(lock.epoch.to_daemon(), MAX_SAFE_INTEGER);
    // It's unknown, not another number.
    assert_eq!(lock.number.for_display(), None);
    // Every lifecycle and save state. The unsaved lock always agrees with it.
    for &lifecycle in Lifecycle::ALL {
        for &save in SaveState::ALL {
            let mut input = snapshot_input();
            input.lifecycle = lifecycle;
            input.unsaved.lock.save = Some(save);
            let s = full(&input);
            // (A closed one is never sent cleaner than the rest of the state. That is tested
            // separately.)
            let closed = matches!(
                lifecycle,
                Lifecycle::Closed
                    | Lifecycle::ClosedProtectionBehind
                    | Lifecycle::ClosedSavingFailed
                    | Lifecycle::ClosedUnsaved
            );
            if !closed {
                assert_eq!(s.lifecycle.known(), Some(lifecycle));
            }
            assert_eq!(s.lock().persistence, LockPersistence::Known(save));
        }
    }
    // Only data that belongs to the phase is sent.
    for &phase in PairingPhase::ALL {
        let mut input = snapshot_input();
        input.pairing = Some(pairing_input(phase, Some(SAS_MARK)));
        let request = full(&input).pairing.unwrap().request;
        let sas = request.as_ref().map(|r| r.sas.is_some());
        let expected = match phase {
            PairingPhase::Pending => Some(true),
            PairingPhase::AwaitingReveal => Some(false),
            _ => None,
        };
        assert_eq!(sas, expected, "{phase:?}");
    }
}

/// A pairing that can't be shown exactly gives the minimal snapshot, not "no pairing".
#[test]
fn a_snapshot_that_cannot_be_built_becomes_the_minimal_one() {
    let minimal_doc = minimal_doc(r#""running""#, r#""pending""#, UNSAVED);
    let check = |input: &SnapshotInput<'_>, what: &str| {
        let result = OkResult::snapshot_with_channel(input, NO_PROBLEM);
        assert!(matches!(result, OkResult::SnapshotMinimal(_)), "{what}");
        let frame = encode_response(&response(CommandResult::Ok(result))).unwrap();
        assert_eq!(frame.as_bytes(), minimal_doc.as_bytes(), "{what}");
    };
    let with = |phase, edit: &dyn Fn(&mut PairingRequestInput<'static>)| {
        let mut pairing = pairing_input(phase, Some(SAS_MARK));
        edit(pairing.request.as_mut().unwrap());
        let mut input = snapshot_input();
        input.pairing = Some(pairing);
        input
    };
    for phase in [PairingPhase::Pending, PairingPhase::AwaitingReveal] {
        check(&with(phase, &|r| r.device_name = "\u{202e}"), "name");
        check(&with(phase, &|r| r.platform = "windows"), "platform");
        check(&with(phase, &|r| r.pairing_id = "x"), "pairing ID");
        check(&with(phase, &|r| r.device_spki_fingerprint = "x"), "key");
        let mut input = with(phase, &|_| {});
        input.pairing.as_mut().unwrap().request = None;
        check(&input, "no request");
    }
    for sas in [None, Some(""), Some("12345"), Some("12345x")] {
        check(&with(PairingPhase::Pending, &|r| r.sas = sas), "code");
    }
    let mut input = snapshot_input();
    input.mode = Mode::Unrecognized;
    check(&input, "mode");

    // Built by hand and invalid: the fallback still sends the lock state.
    let mut broken = parse_snapshot();
    broken.pairing.as_mut().unwrap().request = None;
    let broken = snapshot_response(broken);
    assert!(encode_response(&broken).is_err());
    let frame = encode_response_or_fallback(&broken).unwrap();
    let parsed = decode_response(frame.as_bytes()).unwrap();
    assert_eq!((parsed.id, parsed.seq), (broken.id, broken.seq));
    let CommandResult::Ok(OkResult::SnapshotMinimal(minimal)) = parsed.result else {
        panic!()
    };
    assert!(minimal.lock().locked);
    assert!(!dump(&minimal).contains(SAS_MARK));
}

#[test]
fn a_reply_that_cannot_be_built_becomes_a_small_error() {
    // Two devices out of order: the encoder refuses the page.
    let page = |id: &str| DevicesPage::build(9, [record(id)], None, limit(50));
    let mut devices = page(DEV).items.into_vec();
    devices.extend(page(DEV_LOW).items.into_vec());
    let mut broken = page(DEV);
    broken.items = Bounded::new(devices).unwrap();
    let broken = response(CommandResult::Ok(OkResult::Devices(broken)));
    assert!(encode_response(&broken).is_err());
    let frame = encode_response_or_fallback(&broken).unwrap();
    assert_eq!(
        std::str::from_utf8(frame.as_bytes()).unwrap(),
        resp_doc(r#"{"error":{"code":"replyUnavailable"}}"#)
    );
    // A reply that can be built is sent as it is.
    let fine = response(CommandResult::Ok(OkResult::PairingRejected(Empty {})));
    assert_eq!(
        encode_response_or_fallback(&fine).unwrap().as_bytes(),
        encode_response(&fine).unwrap().as_bytes()
    );
    // Commands that don't need a list keep working.
    for cmd in [
        r#"{"emergencyLock":{}}"#.to_owned(),
        t(r#"{"deviceRevoke":{"deviceId":"<DEV>"}}"#),
    ] {
        assert!(decode_request(req_doc(&cmd).as_bytes()).is_ok());
    }
}

#[test]
fn labels_are_limited_and_stay_separate_from_known_names() {
    let platform = |text: &str| {
        let row = t(DEVICE).replace(r#""android""#, text);
        let doc = format!(
            r#"{{"devices":{{"devicesRevision":1,"items":[{row}],"omitted":0,"nextAfter":null}}}}"#
        );
        let parsed = decode_response(ok_doc(&doc).as_bytes())?;
        // An unrecognized value can be sent on, unchanged.
        let again = encode_response(&parsed).unwrap();
        assert_eq!(std::str::from_utf8(again.as_bytes()).unwrap(), ok_doc(&doc));
        match parsed.result {
            CommandResult::Ok(OkResult::Devices(page)) => {
                Ok::<_, ProtoError>(page.items.as_slice()[0].platform.known())
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(platform(r#""ios""#), Ok(Some(Platform::Ios)));
    let longest = format!("\"{}\"", "a".repeat(32));
    for unknown in [
        r#""windows""#,
        r#""Android""#,
        r#""room.read""#,
        r#""a_b-c.9""#,
        r#""unrecognized""#,
        &longest,
    ] {
        assert_eq!(platform(unknown), Ok(None), "{unknown}");
    }
    let too_long = format!("\"{}\"", "a".repeat(33));
    for bad in [
        r#""""#,
        r#""a b""#,
        r#""a:b""#,
        r#""폰""#,
        r#""a\u0000""#,
        "null",
        "5",
        r#"{"android":null}"#,
        r#"["android"]"#,
        &too_long,
    ] {
        assert!(platform(bad).is_err(), "{bad}");
    }
    // The known names themselves, and nothing that is merely similar.
    for known in Permission::ALL {
        let name = known.as_str();
        assert_eq!(Label::from_stored(name).known(), Some(*known));
        for similar in [
            name.to_uppercase(),
            format!("{name} "),
            format!("{name}."),
            name[1..].to_owned(),
        ] {
            let label = Label::<Permission>::from_stored(&similar);
            assert_eq!(label.known(), None, "{similar}");
        }
    }
}

// ---- lenient frozen frames (appendix A2) -------------------------------------------------------

/// A LockNow from a newer version, whose extra value nests so that the whole document has
/// `depth` levels.
fn newer_lock_now(depth: usize) -> String {
    let inner = depth - 2; // the outer object and the body
    let mut nested = "1".to_owned();
    for i in 0..inner {
        nested = if i % 2 == 0 {
            format!(r#"{{"emergencyUnlock":{nested}}}"#)
        } else {
            format!("[{nested},1e999]")
        };
    }
    t(&format!(
        r#"{{"lockNow":{{"why":{nested},"magic":"agettalk-admin","requestId":"<REQ>"}}}}"#
    ))
}

#[test]
fn a_newer_lock_now_is_accepted_within_the_depth_and_size_limits() {
    let plain = decode_first_frame(FIRST_FRAMES[1].1.as_bytes()).unwrap();
    for depth in 3..=MAX_JSON_DEPTH {
        let doc = newer_lock_now(depth);
        assert_eq!(
            decode_first_frame(doc.as_bytes()).as_ref(),
            Ok(&plain),
            "{doc}"
        );
    }
    let too_deep = newer_lock_now(MAX_JSON_DEPTH + 1);
    assert_eq!(
        decode_first_frame(too_deep.as_bytes()),
        Err(ProtoError::TooDeep)
    );

    let sized = |total: usize| {
        let doc = t(r#"{"lockNow":{"magic":"agettalk-admin","requestId":"<REQ>","note":""}}"#);
        let fill = "n".repeat(total - doc.len());
        doc.replace(r#""note":"""#, &format!(r#""note":"{fill}""#))
    };
    let at = sized(MAX_REQUEST_BYTES);
    assert_eq!(at.len(), MAX_REQUEST_BYTES);
    assert_eq!(decode_first_frame(at.as_bytes()), Ok(plain));
    assert_eq!(
        decode_first_frame(sized(MAX_REQUEST_BYTES + 1).as_bytes()),
        Err(ProtoError::TooLarge)
    );
}

/// Ignored values must be valid JSON, but nothing else about them matters.
#[test]
fn unknown_keys_in_lenient_bodies_are_skipped_without_being_interpreted() {
    let lock = |extra: &str| {
        t(&format!(
            r#"{{"lockNow":{{{extra},"magic":"agettalk-admin","requestId":"<REQ>"}}}}"#
        ))
    };
    let plain = decode_first_frame(FIRST_FRAMES[1].1.as_bytes()).unwrap();
    for extra in [
        r#""z":1,"z":{"z":2},"z":null"#, // the same unknown key three times
        r#""z":1e999999,"y":-0,"x":123456789012345678901234567890"#,
        r#""z":{"magic":"other","magic":2},"Magic":1,"magic ":2"#,
        r#""requestID":"x","request_id":5,"":[]"#,
        r#""protocol":99,"force":true,"unlock":{"expectedLockEpoch":4}"#,
        r#""z":"\ud800""#, // not decoded, so half a surrogate pair doesn't matter
    ] {
        let doc = lock(extra);
        let parsed = decode_first_frame(doc.as_bytes());
        assert_eq!(parsed.as_ref(), Ok(&plain), "{doc}");
        // Nothing of it remains.
        let again = encode_first_frame(&parsed.unwrap()).unwrap();
        assert_eq!(again.as_bytes(), FIRST_FRAMES[1].1.as_bytes());
    }
    for extra in [
        r#""z":"#,
        r#""z":01"#,
        r#""z":nul"#,
        r#""z":[1,]"#,
        r#""z":{"a"}"#,
        r#""z":{1:2}"#,
        r#""z":[}"#,
        "\"z\":\"\u{1}\"",
        r#""z":"\x""#,
        r#"z:1"#,
        // Known keys stay strict, also when they're escaped.
        r#""magic":"agettalk-admin""#,
        r#""magic":"agettalk-admin""#,
        r#""requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa""#,
        r#""z":1,"requestId":null"#,
    ] {
        let doc = lock(extra);
        assert!(decode_first_frame(doc.as_bytes()).is_err(), "{doc}");
    }
}

#[test]
fn extra_keys_never_turn_a_frozen_frame_into_something_else() {
    let extras = r#""approve":true,"pairingApprove":{},"emergencyUnlock":{"expectedLockEpoch":4},"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false},"cmd":{"shutdown":{}}"#;
    for (name, doc) in FIRST_FRAMES {
        let body = format!(r#"{{"{name}":{{"#);
        let extended = doc.replacen(&body, &format!("{body}{extras},"), 1);
        let parsed = decode_first_frame(extended.as_bytes());
        if *name == "stopGracefully" {
            // This could be a forced stop, so it must not run as a normal one.
            assert_eq!(parsed, Err(ProtoError::Schema));
        } else {
            assert_eq!(parsed, decode_first_frame(doc.as_bytes()), "{name}");
        }
        // Next to the known key, nothing is ignored.
        for outer in [
            format!(r#"{{"zz":0,{}"#, &doc[1..]),
            format!(r#"{},"zz":0}}"#, &doc[..doc.len() - 1]),
            format!(r#"{},"emergencyUnlock":{{}}}}"#, &doc[..doc.len() - 1]),
        ] {
            let parsed = decode_first_frame(outer.as_bytes());
            assert_eq!(parsed, Err(ProtoError::Schema), "{outer}");
        }
    }
}

#[test]
fn an_unknown_persistence_still_means_locked() {
    let reply = |persistence: &str| {
        let doc = FIRST_REPLIES[2].1.replace(r#""pending""#, persistence);
        decode_first_reply(doc.as_bytes())
    };
    let long = format!("\"{}\"", "x".repeat(5000));
    for unknown in [
        r#""saved""#,
        r#""queuedTwice""#,
        r#""""#,
        r#""not saved, 저장 안 됨!""#,
        &long,
    ] {
        match reply(unknown) {
            Ok(FirstReply::LockApplied(l)) => {
                assert_eq!(l.persistence, FrozenPersistence::Unrecognized);
                assert_eq!(l.lock_epoch.to_daemon(), 4);
                // It can't be sent on.
                let again = encode_first_reply(&FirstReply::LockApplied(l));
                assert_eq!(again.err(), Some(ProtoError::Unsendable));
            }
            other => panic!("{unknown}: {other:?}"),
        }
    }
    // Not a string: the reply can't be read (the client shows "not confirmed").
    for bad in [
        "null",
        "5",
        "false",
        r#"{"pending":null}"#,
        r#"["pending"]"#,
    ] {
        assert!(reply(bad).is_err(), "{bad}");
    }
    for (applied, frozen) in [
        (AppliedPersistence::Pending, FrozenPersistence::Pending),
        (AppliedPersistence::NotSaved, FrozenPersistence::NotSaved),
    ] {
        assert_eq!(FrozenPersistence::from(applied), frozen);
        assert_eq!(applied.as_str(), frozen.as_str());
    }
}

// ---- what results mean (appendix A4) -----------------------------------------------------------

#[test]
fn save_results_are_final_and_cannot_say_pending() {
    let ok = |outcome: &str| decode_response(done_doc(&t(outcome)).as_bytes()).is_ok();
    for (valid, template) in [
        (
            &["saved", "savedRollbackProtectionBehind"][..],
            r#"{"unlocked":{"save":"<SAVE>"}}"#,
        ),
        (
            &["notSaved", "unknown", "savedRollbackProtectionBehind"][..],
            r#"{"notWithdrawn":{"deviceId":"<DEV>","persistence":"<SAVE>"}}"#,
        ),
    ] {
        for state in [
            "pending",
            "saved",
            "notSaved",
            "unknown",
            "savedRollbackProtectionBehind",
            "unrecognized",
            "newState",
        ] {
            let doc = template.replace("<SAVE>", state);
            assert_eq!(ok(&doc), valid.contains(&state), "{doc}");
        }
    }
    for bad in [
        r#"{"unlocked":{}}"#,
        r#"{"unlocked":{"save":null}}"#,
        r#"{"unlocked":{"save":{"saved":{}}}}"#,
        r#"{"alreadyRevoked":{"deviceId":"<DEV>"}}"#,
        r#"{"alreadyRevoked":{"deviceId":"<DEV>","save":{"pending":{}}}}"#,
        r#"{"revoked":{"deviceId":"<DEV>","save":{"pending":{}}}}"#,
        r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"pending":{}}}}"#,
        // There is one way to say "no such device", and it's an immediate error.
        r#"{"deviceNotFound":{"deviceId":"<DEV>"}}"#,
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

#[test]
fn internal_is_separate_from_everything_that_means_nothing_happened() {
    let outcome = |body: &str| {
        let parsed = decode_response(done_doc(body).as_bytes()).unwrap();
        match parsed.result {
            CommandResult::Ok(OkResult::OperationDone(done)) => done.outcome,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(outcome(r#"{"internal":{}}"#), Outcome::Internal(Empty {}));
    // As the reason of a failure, it would claim something. It's unrecognized there.
    let code = ApprovalStop::Unrecognized;
    assert_eq!(
        outcome(r#"{"approvalStopped":{"code":"internal"}}"#),
        Outcome::ApprovalStopped(ApprovalStopped { code })
    );
    let code = PairingStartFailure::Unrecognized;
    assert_eq!(
        outcome(r#"{"pairingStartFailed":{"code":"internal"}}"#),
        Outcome::PairingStartFailed(PairingStartFailed { code })
    );
}

#[test]
fn unknown_codes_are_received_as_errors_and_never_sent() {
    for code in ["newCode", "new-code", "unrecognized", "Busy", "saved", "ok"] {
        let doc = resp_doc(&format!(r#"{{"error":{{"code":"{code}"}}}}"#));
        let parsed = decode_response(doc.as_bytes()).unwrap();
        let CommandResult::Error(body) = &parsed.result else {
            panic!("{code}: an unknown code must stay an error")
        };
        assert_eq!(body.code, ErrorCode::Unrecognized);
        assert_eq!(
            encode_response(&parsed).err(),
            Some(ProtoError::Unsendable),
            "{code}"
        );
    }
    // (The codes of outcomes are in `typed_failures_only_know_their_own_codes`.)
    // Unknown variants of a result aren't codes, and can't be read as success.
    for bad in [
        r#"{"ok":{"newResult":{}}}"#,
        r#"{"warning":{"code":"busy"}}"#,
    ] {
        assert!(decode_response(resp_doc(bad).as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn only_invalid_request_has_no_id() {
    let seq = SafeU64::new(43).unwrap();
    let invalid = Response::invalid_request(InstanceId::parse(INST).unwrap(), seq);
    let doc = t(
        r#"{"id":null,"instanceId":"<INST>","seq":43,"result":{"error":{"code":"invalidRequest"}}}"#,
    );
    let frame = encode_response(&invalid).unwrap();
    assert_eq!(std::str::from_utf8(frame.as_bytes()).unwrap(), doc);
    assert_eq!(decode_response(doc.as_bytes()), Ok(invalid));

    let with_id = doc.replace(r#""id":null"#, &format!(r#""id":"{REQ}""#));
    assert!(decode_response(with_id.as_bytes()).is_err());
    for result in [
        r#"{"error":{"code":"internal"}}"#,
        r#"{"error":{"code":"newCode"}}"#,
        r#"{"ok":{"pairingRejected":{}}}"#,
    ] {
        let doc = doc.replace(r#"{"error":{"code":"invalidRequest"}}"#, result);
        assert!(decode_response(doc.as_bytes()).is_err(), "{doc}");
    }
    // The fallback can't make up an ID either.
    let mut no_id = response(CommandResult::Ok(OkResult::PairingRejected(Empty {})));
    no_id.id = None;
    assert!(encode_response_or_fallback(&no_id).is_err());
}

// ---- build settings (appendix A5) --------------------------------------------------------------

/// With serde_json's `arbitrary_precision`, numbers reach the decoder as maps, and none of
/// them would decode. A root workspace can turn it on for every crate, so run this there too.
#[test]
fn serde_json_arbitrary_precision_is_off() {
    // Only `arbitrary_precision` can hold a number this large.
    let huge = serde_json::from_str::<serde_json::Value>("1e400");
    assert!(huge.is_err(), "arbitrary_precision is on");
}

// ---- refusals: did the work run? (appendix A9) -------------------------------------------------

fn error_doc(code: &str) -> String {
    let doc = resp_doc(&format!(r#"{{"error":{{"code":"{code}"}}}}"#));
    if code == "invalidRequest" {
        doc.replace(&format!(r#""id":"{REQ}""#), r#""id":null"#)
    } else {
        doc
    }
}

fn not_started_doc(reason: &str) -> String {
    resp_doc(&format!(r#"{{"notStarted":{{"reason":"{reason}"}}}}"#))
}

#[test]
fn not_started_is_a_result_of_its_own_with_exact_json() {
    for (reason, expected) in [
        ("inProgress", NotStartedReason::InProgress),
        ("tooManyOperations", NotStartedReason::TooManyOperations),
        ("tooManyStarts", NotStartedReason::TooManyStarts),
        ("savingStopped", NotStartedReason::SavingStopped),
    ] {
        let doc = not_started_doc(reason);
        let parsed = decode_response(doc.as_bytes()).unwrap();
        assert_eq!(
            parsed.result,
            CommandResult::NotStarted(NotStarted { reason: expected })
        );
        assert_eq!(encode_response(&parsed).unwrap().as_bytes(), doc.as_bytes());
        // It has a request ID like every result except `invalidRequest`.
        assert!(parsed.id.is_some());
        assert_eq!(depth(&doc), 3, "{doc}");
        let no_id = doc.replace(&format!(r#""id":"{REQ}""#), r#""id":null"#);
        assert!(decode_response(no_id.as_bytes()).is_err());
    }
    // `error` is unchanged: it still has exactly the one field.
    for bad in [
        r#"{"error":{"code":"busy","reason":"inProgress"}}"#,
        r#"{"error":{"code":"notStarted","reason":"inProgress"}}"#,
        r#"{"error":{"reason":"inProgress"}}"#,
    ] {
        assert!(decode_response(resp_doc(bad).as_bytes()).is_err(), "{bad}");
    }
    // Only `reason`, exactly once, as a string of the right kind.
    for bad in [
        r#"{"notStarted":{}}"#,
        r#"{"notStarted":null}"#,
        r#"{"notStarted":[]}"#,
        r#"{"notStarted":"inProgress"}"#,
        r#"{"notStarted":{"reason":null}}"#,
        r#"{"notStarted":{"reason":5}}"#,
        r#"{"notStarted":{"reason":["inProgress"]}}"#,
        r#"{"notStarted":{"reason":""}}"#,
        r#"{"notStarted":{"reason":"in progress"}}"#,
        r#"{"notStarted":{"reason":"in.progress"}}"#,
        r#"{"notStarted":{"reason":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
        r#"{"notStarted":{"reason":"inProgress","reason":"inProgress"}}"#,
        r#"{"notStarted":{"reason":"inProgress","code":"busy"}}"#,
        r#"{"notStarted":{"code":"inProgress"}}"#,
        r#"{"notStarted":{"reason":"inProgress"},"error":{"code":"busy"}}"#,
        r#"{"error":{"code":"busy"},"notStarted":{"reason":"inProgress"}}"#,
        r#"{"ok":{"notStarted":{"reason":"inProgress"}}}"#,
    ] {
        assert!(decode_response(resp_doc(bad).as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn an_unknown_not_started_reason_is_not_confirmed_and_never_sent() {
    for reason in [
        "newReason",
        "in-progress",
        "InProgress",
        "x",
        "unrecognized",
    ] {
        let doc = not_started_doc(reason);
        let parsed = decode_response(doc.as_bytes()).unwrap();
        assert_eq!(
            parsed.result,
            CommandResult::NotStarted(NotStarted {
                reason: NotStartedReason::Unrecognized
            }),
            "{reason}"
        );
        assert_eq!(
            encode_response(&parsed).err(),
            Some(ProtoError::Unsendable),
            "{reason}"
        );
        // A server that is made to send it sends `replyUnavailable`: also "not confirmed".
        let frame = encode_response_or_fallback(&parsed).unwrap();
        let sent = decode_response(frame.as_bytes()).unwrap();
        assert_eq!(sent.id, parsed.id);
        assert_eq!(
            sent.result,
            CommandResult::Error(ErrorBody {
                code: ErrorCode::ReplyUnavailable
            })
        );
    }
}

/// `notStarted` is only for requests that were refused. It has no place in the result of an
/// operation that was accepted, which could otherwise be mistaken for "nothing ran".
#[test]
fn not_started_can_not_be_the_outcome_of_an_accepted_operation() {
    for outcome in [
        r#"{"notStarted":{"reason":"inProgress"}}"#,
        r#"{"notStarted":{}}"#,
        r#"{"failed":{"reason":"inProgress"}}"#,
        r#"{"failed":{"code":{"notStarted":{"reason":"inProgress"}}}}"#,
        r#"{"error":{"code":"busy"}}"#,
    ] {
        let doc = done_doc(outcome);
        assert!(decode_response(doc.as_bytes()).is_err(), "{outcome}");
    }
    // (`typed_failures_only_know_their_own_codes` covers them as codes of a failure.)
    // And no known value of those types is one.
    for name in [
        "notStarted",
        "inProgress",
        "tooManyOperations",
        "tooManyStarts",
    ] {
        assert!(!PairingStartFailure::ALL.iter().any(|c| c.as_str() == name));
        assert!(!ApprovalStop::ALL.iter().any(|c| c.as_str() == name));
        assert!(!ErrorCode::ALL.iter().any(|c| c.as_str() == name));
        assert!(!SaveState::ALL.iter().any(|c| c.as_str() == name));
    }
    // It has no `ok` form either.
    let in_ok = ok_doc(r#"{"notStarted":{"reason":"inProgress"}}"#);
    assert!(decode_response(in_ok.as_bytes()).is_err());
}

// ---- lock epoch: refused before, or superseded after (appendix A9, A8) -------------------------

#[test]
fn a_lock_epoch_mismatch_is_only_ever_an_immediate_refusal() {
    // As a refusal, only for an unlock: it started nothing.
    let judge = |cmd: &str, doc: String| {
        let reply = decode_response(doc.as_bytes()).unwrap();
        judge_reply(SentRequest::of(&parse_request(cmd)), reply)
    };
    let unlock = r#"{"emergencyUnlock":{"expectedLockEpoch":4}}"#;
    let refused = judge(unlock, error_doc("lockEpochMismatch"));
    let mismatch = Refusal::Error(ErrorCode::LockEpochMismatch);
    assert!(matches!(refused, Attempt::NotRun(n) if n.refusal() == mismatch));
    // (It isn't a code of any failure: see `typed_failures_only_know_their_own_codes`.)

    // After the unlock was accepted and a newer lock won, the answer is `unlockSuperseded`. It
    // is an outcome, never an error code, and it is not "nothing ran".
    let doc = done_doc(r#"{"unlockSuperseded":{}}"#);
    let parsed = decode_response(doc.as_bytes()).unwrap();
    let CommandResult::Ok(OkResult::OperationDone(done)) = &parsed.result else {
        panic!()
    };
    assert_eq!(done.outcome, Outcome::UnlockSuperseded(Empty {}));
    let as_error = judge(unlock, error_doc("unlockSuperseded"));
    let unknown = Refusal::Error(ErrorCode::Unrecognized);
    let unclear = Attempt::Unconfirmed(AttemptProblem::Refusal(unknown));
    assert_eq!(as_error, unclear);
    assert!(decode_response(done_doc(r#"{"lockEpochMismatch":{}}"#).as_bytes()).is_err());

    // Neither says what the current lock state is: there is no field for it.
    for bad in [
        done_doc(r#"{"unlockSuperseded":{"locked":true}}"#),
        done_doc(r#"{"unlockSuperseded":{"lockEpoch":5}}"#),
        resp_doc(r#"{"error":{"code":"lockEpochMismatch","locked":true}}"#),
        resp_doc(r#"{"error":{"code":"lockEpochMismatch","lockEpoch":5}}"#),
        done_doc(
            r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"superseded":{"locked":false}}}}"#,
        ),
    ] {
        assert!(decode_response(bad.as_bytes()).is_err(), "{bad}");
    }
}

// ---- duplicate device IDs (appendix A9) --------------------------------------------------------

/// Every order of `0..n`.
fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn go(items: &mut Vec<usize>, k: usize, out: &mut Vec<Vec<usize>>) {
        if k == items.len() {
            out.push(items.clone());
            return;
        }
        for i in k..items.len() {
            items.swap(k, i);
            go(items, k + 1, out);
            items.swap(k, i);
        }
    }
    let mut out = Vec::new();
    go(&mut (0..n).collect(), 0, &mut out);
    out
}

fn revoked_record(name: &'static str, at: i64, save: SaveState) -> DeviceInput<'static> {
    let mut r = record(DEV);
    r.name = name;
    r.revoked = Some(RevokedInput { at, save });
    r.permissions = vec!["room.read"];
    r
}

fn only_page_of(records: Vec<DeviceInput<'static>>) -> DevicesPage {
    devices_over_the_wire(DevicesPage::build(9, records, None, limit(50)))
}

fn shown(page: &DevicesPage) -> &Device {
    assert_eq!(page.items.as_slice().len(), 1);
    &page.items.as_slice()[0]
}

fn shown_save(device: &Device) -> SaveState {
    match &device.revocation {
        Revocation::Revoked(r) => r.save,
        other => panic!("not revoked: {other:?}"),
    }
}

#[test]
fn a_duplicate_device_id_shows_a_revoked_record_in_every_input_order() {
    let make = |i: usize| match i {
        0 => record(DEV), // active, with three permissions
        1 => {
            let mut r = record(DEV);
            r.name = "Other";
            r.permissions = vec!["room.create"];
            r
        }
        2 => revoked_record("Revoked", 500, SaveState::Saved),
        _ => unreachable!(),
    };
    let reference = only_page_of(vec![make(0), make(1), make(2)]);
    for order in permutations(3) {
        let page = only_page_of(order.iter().map(|i| make(*i)).collect());
        assert_eq!(page, reference, "order {order:?}");
        let device = shown(&page);
        assert!(device.is_revoked(), "order {order:?}");
        // One whole record: nothing from the active ones.
        assert_eq!(device.name.as_ref().unwrap().as_str(), "Revoked");
        assert_eq!(device.permissions.as_slice().len(), 1);
        assert_eq!(page.omitted, 2, "the others are counted");
    }
    // With just one other record, and next to another device.
    let make = |i: usize| match i {
        0 => record(DEV),
        1 => revoked_record("Revoked", 1, SaveState::Pending),
        _ => record(DEV_LOW),
    };
    for order in permutations(3) {
        let page = devices_over_the_wire(DevicesPage::build(
            9,
            order.iter().map(|i| make(*i)),
            None,
            limit(50),
        ));
        assert_eq!(page.items.as_slice().len(), 2, "{order:?}");
        let device = page
            .items
            .as_slice()
            .iter()
            .find(|d| d.device_id.to_string() == DEV)
            .unwrap();
        assert!(device.is_revoked(), "{order:?}");
        assert_eq!(shown_save(device), SaveState::Pending);
        assert_eq!(page.omitted, 1);
    }
}

#[test]
fn duplicate_revoked_records_show_the_most_cautious_save_in_every_order() {
    // From least to most cautious.
    let ladder = [
        SaveState::Saved,
        SaveState::SavedRollbackProtectionBehind,
        SaveState::Pending,
        SaveState::NotSaved,
        SaveState::Unknown,
    ];
    let names = ["A", "B", "C", "D", "E"];
    let make = |i: usize| revoked_record(names[i], 100 + i as i64, ladder[i]);
    // All five, then without the most cautious, and so on: the shown save never claims more
    // than the least certain record says.
    for keep in (1..=5).rev() {
        let reference = only_page_of((0..keep).map(make).collect());
        assert_eq!(
            shown_save(shown(&reference)),
            ladder[keep - 1],
            "keep {keep}"
        );
        assert_eq!(reference.omitted as usize, keep - 1);
        for order in permutations(keep) {
            let page = only_page_of(order.iter().map(|i| make(*i)).collect());
            assert_eq!(page, reference, "keep {keep}, order {order:?}");
        }
    }
    // Every pair, in both orders.
    for (a, sa) in ladder.iter().enumerate() {
        for (b, sb) in ladder.iter().enumerate() {
            for flip in [false, true] {
                let mut records = vec![make(a), make(b)];
                if flip {
                    records.reverse();
                }
                let page = only_page_of(records);
                let want = if a >= b { sa } else { sb };
                assert_eq!(shown_save(shown(&page)), *want, "{sa:?} and {sb:?}");
            }
        }
    }
    // The same save with different details: still one answer for every order.
    let make = |i: usize| revoked_record(names[i], [300, 100, 200][i], SaveState::NotSaved);
    let reference = only_page_of((0..3).map(make).collect());
    assert_eq!(shown(&reference).name.as_ref().unwrap().as_str(), "B");
    for order in permutations(3) {
        let page = only_page_of(order.iter().map(|i| make(*i)).collect());
        assert_eq!(page, reference, "order {order:?}");
    }
}

#[test]
fn duplicate_active_records_show_one_whole_record_in_every_order() {
    let make = |i: usize| {
        let mut r = record(DEV);
        match i {
            0 => {
                r.name = "Few";
                r.permissions = vec!["room.read"];
            }
            1 => {
                r.name = "Most";
                r.permissions = vec!["room.write", "room.create", "room.read"];
            }
            2 => {
                r.name = "Mid";
                r.permissions = vec!["room.approve", "room.read"];
            }
            // As many permissions as `Most`, but not the same record.
            3 => {
                r.name = "Also most";
                r.permissions = vec!["room.approve", "room.create", "room.read"];
                r.expires_at += 1;
            }
            _ => unreachable!(),
        }
        r
    };
    let reference = only_page_of((0..4).map(make).collect());
    let device = shown(&reference);
    assert!(!device.is_revoked());
    assert_eq!(reference.omitted, 3);
    // One whole record: its permissions are exactly its own, never a union.
    let permissions: Vec<&str> = device
        .permissions
        .as_slice()
        .iter()
        .map(|p| p.known().unwrap().as_str())
        .collect();
    let name = device.name.as_ref().unwrap().as_str();
    match name {
        "Most" => assert_eq!(permissions, ["room.create", "room.read", "room.write"]),
        "Also most" => assert_eq!(permissions, ["room.approve", "room.create", "room.read"]),
        other => panic!("{other}: not a record with the most permissions"),
    }
    for order in permutations(4) {
        let page = only_page_of(order.iter().map(|i| make(*i)).collect());
        assert_eq!(page, reference, "order {order:?}");
    }
}

#[test]
fn paging_with_duplicate_device_ids_still_moves_forward() {
    // Four IDs. Two of them are repeated, and one of the repeats is revoked.
    let ids: Vec<String> = (0..4).map(sendable_id).collect();
    let make = |i: usize| -> DeviceInput<'_> {
        match i {
            0..=3 => record(&ids[i]),
            4 => record(&ids[1]),
            5 => {
                let mut r = revoked_record("Revoked", 7, SaveState::Unknown);
                r.device_id = &ids[1];
                r
            }
            _ => record(&ids[3]),
        }
    };
    let orders: Vec<Vec<usize>> = (0..40)
        .map(|n| {
            // A spread of orders: rotations and reversals of a few shuffles.
            let mut order: Vec<usize> = (0..7).collect();
            order.rotate_left(n % 7);
            if n % 2 == 1 {
                order.reverse();
            }
            order.swap(n % 3, 3 + n % 4);
            order
        })
        .collect();
    for size in 1..=5 {
        let mut reference: Option<Vec<DevicesPage>> = None;
        for order in &orders {
            let mut after = None;
            let mut seen: Vec<String> = Vec::new();
            let mut pages = Vec::new();
            loop {
                let input = order.iter().map(|i| make(*i));
                let page = DevicesPage::build(9, input, after, limit(size));
                let page = devices_over_the_wire(page);
                page.check_follows(after).unwrap();
                assert!(page.next_after.is_none() || page.next_after > after);
                let items = page.items.as_slice().iter();
                seen.extend(items.map(|d| d.device_id.to_string()));
                // The ones left out are the same on every page.
                assert_eq!(page.omitted, 3, "size {size}, order {order:?}");
                after = page.next_after;
                pages.push(page);
                assert!(pages.len() <= 5, "paging doesn't end");
                if after.is_none() {
                    break;
                }
            }
            assert_eq!(seen, ids, "every device once, size {size}, order {order:?}");
            let device = pages
                .iter()
                .flat_map(|p| p.items.as_slice())
                .find(|d| d.device_id.to_string() == ids[1])
                .unwrap();
            assert!(device.is_revoked(), "size {size}, order {order:?}");
            match &reference {
                None => reference = Some(pages),
                Some(first) => assert_eq!(&pages, first, "size {size}, order {order:?}"),
            }
        }
    }
}

// ---- duplicate audit seq (appendix A9) ---------------------------------------------------------

#[test]
fn a_shared_audit_seq_omits_every_entry_that_has_it() {
    let entry = |seq: u64, at: i64, event: Label<AuditEvent>| AuditInput {
        seq,
        at,
        event,
        device_id: None,
    };
    let revoked = || Label::from(AuditEvent::DeviceRevoked);
    let locked = || Label::from(AuditEvent::EmergencyLocked);
    // `seq` 9 and 6 are alone; 7 is there twice (with different contents); 5 three times.
    let make = |i: usize| match i {
        0 => entry(9, 1, revoked()),
        1 => entry(7, 2, revoked()),
        2 => entry(7, 3, locked()),
        3 => entry(6, 4, locked()),
        4 => entry(5, 5, revoked()),
        5 => entry(5, 5, revoked()),
        6 => entry(5, 6, locked()),
        _ => unreachable!(),
    };
    let build = |order: &[usize], size: usize| {
        let page = AuditPage::build(order.iter().map(|i| make(*i)), limit(size));
        match over_the_wire(OkResult::Audit(page)) {
            OkResult::Audit(page) => page,
            other => panic!("{other:?}"),
        }
    };
    let seqs = |page: &AuditPage| -> Vec<u64> {
        let entries = page.entries.as_slice().iter();
        entries.map(|e| e.seq.get()).collect()
    };
    for size in [100, 2, 1] {
        let reference = build(&[0, 1, 2, 3, 4, 5, 6], size);
        // None of the entries with `seq` 7 or 5 is sent, and all five are counted.
        assert_eq!(reference.omitted, 5, "size {size}");
        let want: Vec<u64> = [9, 6].into_iter().take(size).collect();
        assert_eq!(seqs(&reference), want, "size {size}");
        for order in permutations(7) {
            let page = build(&order, size);
            assert_eq!(page, reference, "size {size}, order {order:?}");
        }
    }
    // Everything shared: an empty page that says so.
    let page = AuditPage::build([make(1), make(2)], limit(10));
    assert_eq!((page.entries.as_slice().len(), page.omitted), (0, 2));
    // A shared `seq` next to one that is too large: each entry is counted once.
    let big = entry(MAX_SAFE_INTEGER + 1, 1, revoked());
    let page = AuditPage::build([make(1), big, make(2), make(0)], limit(10));
    assert_eq!((seqs(&page), page.omitted), (vec![9], 3));
}

// ---- lenient bodies: an escaped duplicate of a known key (appendix A2, A9) ----------------------

/// A key with `\u00xx` escapes: only its first character, or all of them.
fn escaped_key(quoted: &str, all: bool) -> String {
    let key = &quoted[1..quoted.len() - 1];
    let mut out = String::from("\"");
    for (i, c) in key.chars().enumerate() {
        if all || i == 0 {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn decoded_text(kind: Kind, doc: &str) -> String {
    match kind {
        Kind::First => format!("{:?}", decode_first_frame(doc.as_bytes())),
        Kind::FirstReply => format!("{:?}", decode_first_reply(doc.as_bytes())),
        Kind::Request | Kind::Response => panic!("{kind:?} has no lenient body"),
    }
}

/// An unknown key may be repeated, but a known one never may, however it is spelled. The
/// repeat has the same valid value, so only the repeat itself is wrong: a decoder that kept
/// the last value, or ignored the second one, would accept these. (The generic mutation of
/// this kind repeats the key with a wrong value, which is refused for that reason alone.)
#[test]
fn an_escaped_duplicate_of_a_known_key_is_refused_in_every_lenient_body() {
    let (mut documents, mut refused, mut spelled_once) = (0, 0, 0);
    for (kind, doc) in corpus() {
        let Some(body) = lenient_object(kind, &doc) else {
            continue;
        };
        documents += 1;
        let (s, e) = objects(&doc)[body];
        for (ks, ke, me) in members(&doc, s, e) {
            let key = &doc[ks..ke];
            let value = &doc[ke + 1..me];
            // The plain spelling again (the control: it is the repeat itself that is refused),
            // and two escaped spellings.
            let mut spellings = vec![key.to_owned()];
            spellings.extend([false, true].map(|all| escaped_key(key, all)));
            for spelling in &spellings {
                let repeat = format!("{spelling}:{value}");
                let appended = format!("{},{repeat}{}", &doc[..e - 1], &doc[e - 1..]);
                let prepended = format!("{}{repeat},{}", &doc[..=s], &doc[s + 1..]);
                for repeated in [appended, prepended] {
                    assert_eq!(
                        decodes(kind, &repeated),
                        Err(ProtoError::Schema),
                        "{kind:?} {key} as {spelling}: {repeated}"
                    );
                    refused += 1;
                }
            }
            // Written once in an escaped spelling, it is the same key: the same document.
            for all in [false, true] {
                let spelling = escaped_key(key, all);
                let once = format!("{}{spelling}:{value}{}", &doc[..ks], &doc[me..]);
                assert_eq!(
                    decoded_text(kind, &once),
                    decoded_text(kind, &doc),
                    "{kind:?} {key}: {once}"
                );
                spelled_once += 1;
            }
        }
    }
    eprintln!("NUMBERS escaped duplicates: {documents} bodies, {refused} refused");
    // 7 bodies with 4+2+5+3+6+3+1 known keys: 3 spellings in 2 places, and 2 spellings alone.
    assert_eq!(documents, 7);
    assert_eq!(refused, 24 * 3 * 2);
    assert_eq!(spelled_once, 24 * 2);
}

// ---- a request and its reply together (appendix A15) -------------------------------------------

fn parse_request(cmd: &str) -> Request {
    decode_request(req_doc(cmd).as_bytes()).unwrap()
}

/// One request for each command.
fn one_of_each_command() -> Vec<(&'static str, Request)> {
    let mut seen = std::collections::BTreeSet::new();
    commands()
        .into_iter()
        .filter(|(name, _)| seen.insert(*name))
        .map(|(name, cmd)| (name, parse_request(&cmd)))
        .collect()
}

/// For each code, the commands that certainly started nothing. Written from appendix A15, not
/// from the code. Every other pair is "unconfirmed".
const NOT_RUN: &[(&str, &[&str])] = &[
    // A repeated reject or cancel can get `pairingChanged` or `staleSession` because the first
    // attempt ran and its reply was lost (appendix A29, 3.1). They are in `UNCLEAR`.
    ("pairingChanged", &["pairingApprove"]),
    ("pairingActive", &["pairingStart"]),
    ("staleSession", &["pairingQr"]),
    ("sessionNotOpen", &["pairingQr"]),
    ("deviceNotFound", &["deviceRevoke"]),
    ("lockEpochMismatch", &["emergencyUnlock"]),
    ("lockSavePending", &["emergencyUnlock"]),
    ("notLocked", &["emergencyUnlock"]),
    (
        "rateLimited",
        &[
            "snapshot",
            "devicesList",
            "auditList",
            "operationGet",
            "pairingStart",
            "pairingQr",
            "pairingCancel",
            "pairingApprove",
            "pairingReject",
            "emergencyUnlock",
            "profilesList",
            "sshKeysList",
            "hostKeysList",
            "roomsList",
            "approvalKeysList",
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyImport",
            "sshKeyRemove",
            "hostKeyApprove",
            "hostKeyForget",
            "networkGet",
            "roomRemove",
            "networkSet",
            "devicePermissionSet",
            "approvalKeyApprove",
            "execProfilesList",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
            "approvalKeyRevoke",
        ],
    ),
    (
        "shuttingDown",
        &[
            "auditList",
            "pairingStart",
            "pairingQr",
            "pairingApprove",
            "emergencyUnlock",
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyImport",
            "sshKeyRemove",
            "hostKeyApprove",
            "hostKeyForget",
            "roomRemove",
            "networkSet",
            "devicePermissionSet",
            "approvalKeyApprove",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
            "approvalKeyRevoke",
        ],
    ),
    ("notShuttingDown", &["shutdownForce", "shutdownAbandon"]),
    ("unsavedChanged", &["shutdownForce", "shutdownAbandon"]),
    ("nothingUnsaved", &["shutdownForce"]),
    ("notStuck", &["shutdownAbandon"]),
    // S5-1: the daemon checks each of these before it writes or changes anything.
    (
        "invalidProfile",
        &[
            "profileCreate",
            "profileUpdate",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileCwdLabelsSet",
        ],
    ),
    (
        "forbiddenTarget",
        &[
            "profileCreate",
            "profileUpdate",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
        ],
    ),
    ("invalidSetting", &["networkSet"]),
    (
        "itemNotFound",
        &[
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyRemove",
            "hostKeyForget",
            "roomRemove",
            "devicePermissionSet",
            "approvalKeyApprove",
            "approvalKeyRevoke",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
        ],
    ),
    (
        "fileUnreadable",
        &[
            "profileCreate",
            "profileUpdate",
            "sshKeyImport",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
        ],
    ),
    ("keyNotEncrypted", &["sshKeyImport"]),
    ("keyUnsupported", &["sshKeyImport"]),
    ("alreadyExists", &["sshKeyImport"]),
    ("keyInUse", &["sshKeyRemove"]),
    (
        "tooMany",
        &[
            "profileCreate",
            "sshKeyImport",
            "hostKeyApprove",
            "execProfileCreate",
        ],
    ),
    ("notPending", &["hostKeyApprove"]),
    ("fingerprintMismatch", &["hostKeyApprove"]),
    ("codeMismatch", &["approvalKeyApprove"]),
    (
        "configLocked",
        &[
            "profileCreate",
            "profileUpdate",
            "sshKeyImport",
            "hostKeyApprove",
            "approvalKeyApprove",
            "networkSet",
            "devicePermissionSet",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileCwdLabelsSet",
        ],
    ),
    (
        "configNotSaved",
        &[
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyImport",
            "sshKeyRemove",
            "hostKeyApprove",
            "hostKeyForget",
            "roomRemove",
            "networkSet",
            "devicePermissionSet",
            "approvalKeyApprove",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
            "approvalKeyRevoke",
        ],
    ),
];

/// For each other code, the commands that can get it, although it doesn't say what happened. No
/// other pair is allowed. From appendices A13, A15, A19 and A20, the daemon's errors
/// (`StartError`, `ApproveError`, `ReadError`, `PairingError`, `ForceError`) and the docs of
/// each code, not from the table in the code.
const UNCLEAR: &[(&str, &[&str])] = &[
    ("idConflict", &["any"]),
    ("replyUnavailable", &["any"]),
    ("internal", &["any"]),
    // Unknown codes can come from a newer daemon.
    ("unrecognized", &["any"]),
    ("emergencyLocked", &["pairingStart", "pairingApprove"]),
    (
        "pairingFailed",
        &[
            "pairingStart",
            "pairingCancel",
            "pairingApprove",
            "pairingReject",
        ],
    ),
    ("storageBusy", &["auditList"]),
    ("shutdownFinished", &["shutdownForce", "shutdownAbandon"]),
    ("pairingChanged", &["pairingReject"]),
    ("staleSession", &["pairingCancel", "pairingReject"]),
    // S5-1: the write's outcome isn't known.
    (
        "configSaveUnknown",
        &[
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyImport",
            "sshKeyRemove",
            "hostKeyApprove",
            "hostKeyForget",
            "roomRemove",
            "networkSet",
            "devicePermissionSet",
            "approvalKeyApprove",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
            "approvalKeyRevoke",
        ],
    ),
];

/// What each command and code must give, for a reply with the right ID and instance.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Meaning {
    NotRun,
    Unclear,
    NotAllowed,
}

fn meaning(command: &str, name: &str) -> Meaning {
    let in_table = |table: &[(&str, &[&str])]| {
        let mut entries = table.iter().filter(|(n, _)| *n == name);
        entries.any(|(_, commands)| commands.contains(&command) || commands.contains(&"any"))
    };
    match (
        in_table(NOT_RUN) || in_table(NOT_STARTED),
        in_table(UNCLEAR),
    ) {
        (true, false) => Meaning::NotRun,
        (false, true) => Meaning::Unclear,
        (false, false) => Meaning::NotAllowed,
        (true, true) => panic!("{command} {name} is in both tables"),
    }
}

const NOT_STARTED: &[(&str, &[&str])] = &[
    ("inProgress", &["emergencyUnlock"]),
    (
        "tooManyOperations",
        &[
            "pairingStart",
            "pairingApprove",
            "emergencyUnlock",
            // S5-1: a configuration change shares the limit of approvals.
            "profileCreate",
            "profileUpdate",
            "profileDisable",
            "sshKeyImport",
            "sshKeyRemove",
            "hostKeyApprove",
            "hostKeyForget",
            "roomRemove",
            "networkSet",
            "devicePermissionSet",
            "approvalKeyApprove",
            "execProfileCreate",
            "execProfileUpdate",
            "execProfileReapprove",
            "execProfileDisable",
            "execProfileCwdLabelsSet",
            "approvalKeyRevoke",
        ],
    ),
    ("tooManyStarts", &["pairingStart"]),
    // The daemon checks this before it accepts a start, and its tests show that the refusal
    // changes nothing (appendix A30 (f)). For no other command.
    ("savingStopped", &["pairingStart"]),
];

/// Every command with every refusal, each with the right, another and no ID, and with the right
/// and another instance. And what the server may send of it.
#[test]
fn every_command_and_refusal_is_decided_only_for_its_own_reply() {
    let mut refusals: Vec<(CommandResult, Refusal, &str, &[&str])> = Vec::new();
    let listed = |table: &'static [(&str, &[&str])], name: &str| -> &'static [&'static str] {
        let entry = table.iter().find(|(n, _)| *n == name);
        entry.map_or(&[], |(_, commands)| commands)
    };
    for &code in ErrorCode::ALL.iter().chain(&[ErrorCode::Unrecognized]) {
        let result = CommandResult::Error(ErrorBody { code });
        let commands = listed(NOT_RUN, code.as_str());
        refusals.push((result, Refusal::Error(code), code.as_str(), commands));
    }
    let unknown = NotStartedReason::Unrecognized;
    for &reason in NotStartedReason::ALL.iter().chain(&[unknown]) {
        let result = CommandResult::NotStarted(NotStarted { reason });
        let commands = listed(NOT_STARTED, reason.as_str());
        refusals.push((
            result,
            Refusal::NotStarted(reason),
            reason.as_str(),
            commands,
        ));
    }
    // Every name in the tables is a real code, and is used.
    let names: Vec<&str> = refusals.iter().map(|r| r.2).collect();
    for (name, _) in NOT_RUN.iter().chain(NOT_STARTED) {
        assert!(names.contains(name), "{name}");
    }

    let commands = one_of_each_command();
    assert_eq!((commands.len(), refusals.len()), (39, 43 + 5));
    let right = RequestId::parse(REQ).unwrap();
    let other = RequestId::parse(PAIR).unwrap();
    let (mut not_run, mut unconfirmed, mut lost, mut allowed) = (0, 0, 0, 0);
    for (name, request) in &commands {
        for (result, refusal, code, safe) in &refusals {
            for id in [Some(right), Some(other), None] {
                for instance in [INST, BRIDGE] {
                    let reply = Response {
                        id,
                        instance_id: InstanceId::parse(instance).unwrap(),
                        seq: SafeU64::new(42).unwrap(),
                        result: match result {
                            CommandResult::Error(e) => CommandResult::Error(e.clone()),
                            CommandResult::NotStarted(n) => CommandResult::NotStarted(n.clone()),
                            CommandResult::Ok(_) => unreachable!(),
                        },
                    };
                    let sent = SentRequest::of(request);
                    if id == Some(right) {
                        // The server answers its own run's requests with exactly what is
                        // allowed, and another run's with nothing but `instanceChanged`.
                        let run = InstanceId::parse(instance).unwrap();
                        let expected = match (instance, *code) {
                            (_, "unrecognized") => false,
                            (INST, "instanceChanged") => false,
                            (INST, code) => meaning(name, code) != Meaning::NotAllowed,
                            (_, code) => code == "instanceChanged",
                        };
                        let may = sent.may_answer(run, &reply.result);
                        assert_eq!(may, expected, "server: {name} {code} {instance}");
                        allowed += usize::from(may);
                    }
                    let attempt = judge_reply(sent, reply);
                    let what = format!("{name} {code} {id:?} {instance}: {attempt:?}");
                    let get = *name == "operationGet";
                    match attempt {
                        Attempt::Unconfirmed(problem) => {
                            let expected = match (id, instance) {
                                (None, _) => AttemptProblem::NoId,
                                (Some(id), _) if id != right => AttemptProblem::OtherRequest,
                                (_, BRIDGE) => AttemptProblem::OtherInstance,
                                _ if *code == "instanceChanged" => {
                                    AttemptProblem::SameInstanceChanged
                                }
                                _ if meaning(name, code) == Meaning::Unclear => {
                                    AttemptProblem::Refusal(*refusal)
                                }
                                _ => AttemptProblem::NotAllowed(*refusal),
                            };
                            assert_eq!(problem, expected, "{what}");
                            assert!(id != Some(right) || !get || instance == INST, "{what}");
                            if instance == INST && id == Some(right) {
                                assert!(!safe.contains(name), "{what}");
                            }
                            unconfirmed += 1;
                        }
                        Attempt::NotRun(n) => {
                            assert_eq!((id, instance), (Some(right), INST), "{what}");
                            assert!(safe.contains(name), "{what}");
                            assert_eq!(n.refusal(), *refusal);
                            not_run += 1;
                        }
                        Attempt::OperationLost => {
                            // Never from the operation's own run (F6).
                            assert!(get && id == Some(right) && instance == BRIDGE, "{what}");
                            lost += 1;
                        }
                        Attempt::Answered(_) => panic!("{what}"),
                    }
                }
            }
        }
    }
    eprintln!(
        "NUMBERS refusals: {not_run} not run, {lost} operation lost, {unconfirmed} unconfirmed, \
         {allowed} allowed for the server"
    );
    let safe: usize = NOT_RUN.iter().chain(NOT_STARTED).map(|e| e.1.len()).sum();
    assert_eq!(not_run, safe);
    assert_eq!(lost, 48);
    assert_eq!(not_run + lost + unconfirmed, 39 * 48 * 3 * 2);
    // Those, the 12 pairs of one code (3 more since a repeated reject or cancel is unclear)
    // and the 17 configuration changes with `configSaveUnknown`,
    // 3 codes for all 39, and `instanceChanged` for all 39.
    assert_eq!(allowed, safe + 12 + 17 + 3 * 39 + 39);
}

/// From the design and the daemon's code, not from `Asked::effect`. A new command doesn't
/// compile until it is in here too.
#[test]
fn every_command_is_a_read_or_a_change() {
    for (name, request) in one_of_each_command() {
        let expected = match &request.cmd {
            // They only look at memory.
            Command::Snapshot(_) | Command::DevicesList(_) | Command::OperationGet(_) => {
                Effect::Read
            }
            // Design: it can be repeated ("returning to the page needs a new `pairingQr`").
            Command::PairingQr(_) => Effect::Read,
            // `audit_log` starts with `Store::ready`, which can write.
            Command::AuditList(_) => Effect::Change,
            Command::PairingStart(_)
            | Command::PairingCancel(_)
            | Command::PairingApprove(_)
            | Command::PairingReject(_)
            | Command::DeviceRevoke(_)
            | Command::EmergencyLock(_)
            | Command::EmergencyUnlock(_)
            | Command::Shutdown(_)
            | Command::ShutdownForce(_)
            | Command::ShutdownAbandon(_) => Effect::Change,
            // S5-1: the daemon answers them from its memory only.
            Command::ProfilesList(_)
            | Command::SshKeysList(_)
            | Command::HostKeysList(_)
            | Command::ApprovalKeysList(_)
            | Command::RoomsList(_)
            | Command::NetworkGet(_)
            | Command::ExecProfilesList(_)
            // J2, J3, B5, H4: from memory too.
            | Command::PcActivity(_)
            | Command::RetentionGet(_)
            | Command::ServerKeysGet(_)
            // G5: the AI group's reads (the store, the model table, the root's folder names).
            | Command::AiSettingsGet(_)
            | Command::AiModelCatalogGet(_)
            | Command::AiParticipantsList(_)
            | Command::AiProjectsList(_)
            // P3g2: the store and the CLIs' config files, read only; nothing is run.
            | Command::McpStatus(_)
            | Command::McpDetect(_)
            | Command::McpPreview(_)
            // P4e: the store, read only.
            | Command::ScheduleList(_)
            // Step 5: the store, read only (no value is read out).
            | Command::BrowserSiteList(_)
            // The desktop VM idle time, from memory.
            | Command::DesktopVmGet(_) => Effect::Read,
            // They write the store and change what can connect or approve.
            Command::ProfileCreate(_)
            | Command::ProfileUpdate(_)
            | Command::ProfileDisable(_)
            | Command::SshKeyImport(_)
            | Command::SshKeyRemove(_)
            | Command::HostKeyApprove(_)
            | Command::HostKeyForget(_)
            | Command::ApprovalKeyApprove(_)
            | Command::ApprovalKeyRevoke(_)
            | Command::RoomRemove(_)
            | Command::NetworkSet(_)
            | Command::DevicePermissionSet(_)
            | Command::ExecProfileCreate(_)
            | Command::ExecProfileUpdate(_)
            | Command::ExecProfileReapprove(_)
            | Command::ExecProfileDisable(_)
            | Command::ExecProfileCwdLabelsSet(_)
            | Command::SshKeyReplace(_)
            | Command::CliSessionsEndAll(_)
            | Command::RetentionSet(_)
            | Command::HistoryClear(_)
            // SEC-KEY-*: they write the store and change the keys or what can connect.
            | Command::ServerCertRenew(_)
            | Command::ServerKeyPrepare(_)
            | Command::ServerKeyCancel(_)
            | Command::ServerKeyActivate(_)
            | Command::DeviceCaReset(_)
            // L8, L5: the patterns and the backup. Opening a backup file writes nothing, but it
            // is a long, secret-carrying request: a change like the others.
            | Command::ProfileSensitiveSet(_)
            | Command::BackupCreate(_)
            | Command::BackupInspect(_)
            | Command::BackupRestore(_)
            // G5: the AI root, the agents' metadata, model and icon.
            | Command::AiSettingsSet(_)
            | Command::ExecProfileAgentSet(_)
            | Command::ExecProfileModelSet(_)
            | Command::AiAgentIconSet(_)
            | Command::AiAgentIconClear(_)
            // P3g2: the store, a CLI's config file and its backups, a token.
            | Command::McpFeatureSet(_)
            | Command::McpPortSet(_)
            | Command::CliVerifiedSet(_)
            | Command::CliVerifiedRemove(_)
            | Command::McpApply(_)
            | Command::McpRemove(_)
            | Command::McpRestore(_)
            | Command::McpStaticTokenIssue(_)
            | Command::McpStaticTokenRevoke(_)
            // P4e: a schedule record and its audit entry.
            | Command::SchedulePause(_)
            | Command::ScheduleResume(_)
            | Command::ScheduleDelete(_)
            // Step 5: a sealed site record, an approval, their audit entries.
            | Command::BrowserSiteAdd(_)
            | Command::BrowserSiteEdit(_)
            | Command::BrowserSiteRemove(_)
            | Command::BrowserApprovalRevoke(_)
            // The desktop VM idle time: the store and its audit entry.
            | Command::DesktopVmSet(_) => Effect::Change,
        };
        assert_eq!(effect(&request.cmd), expected, "{name}");
    }
}

/// S5-1: each configuration change is answered only by its own kind of `configSaved`, and an
/// action covers only transmissions with the same arguments.
#[test]
fn a_config_change_is_answered_only_by_its_own_kind() {
    let saved = config_saved();
    let mut answered = 0;
    for (command, request) in one_of_each_command() {
        for (owner, ok) in &saved {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            let fits = *owner == command;
            assert_eq!(sent.may_answer(reply.instance_id, &reply.result), fits);
            let attempt = judge_reply(sent, reply);
            if fits {
                assert!(matches!(attempt, Attempt::Answered(_)), "{command}");
                answered += 1;
            } else {
                assert_eq!(
                    attempt,
                    Attempt::Unconfirmed(AttemptProblem::WrongAnswer),
                    "{command} {owner}"
                );
            }
        }
    }
    assert_eq!(answered, 17);
    // Another host, another action; the same arguments, the same action, whatever the code.
    let approve = |host: &str| {
        parse_request(&format!(
            r#"{{"hostKeyApprove":{{"host":"{host}","port":22,"fingerprint":"{SSH_FP}"}}}}"#
        ))
        .cmd
    };
    let action = Action::new(&approve("a.example"));
    assert!(action.is_for(&approve("a.example")));
    assert!(!action.is_for(&approve("b.example")));
    let code = |c: &str| {
        parse_request(&t(&format!(
            r#"{{"approvalKeyApprove":{{"deviceId":"<DEV>","keyFingerprint":"<FP>","code":"{c}"}}}}"#
        )))
        .cmd
    };
    assert!(Action::new(&code("111111")).is_for(&code("222222")));
    assert!(!format!("{:?}", Action::new(&code("123456"))).contains("123456"));
}

/// Every command with every success. Data only comes out of the right one, with the request's
/// own arguments, ID and instance.
#[test]
fn a_success_only_answers_its_own_request() {
    let kinds = |name: &str| -> &'static [&'static str] {
        match name {
            "accepted" => &["pairingStart", "pairingApprove", "emergencyUnlock"],
            "snapshot" | "snapshotMinimal" => &["snapshot"],
            "devices" => &["devicesList"],
            "audit" => &["auditList"],
            "pairingQr" => &["pairingQr"],
            "pairingCancelled" => &["pairingCancel"],
            "pairingRejected" => &["pairingReject"],
            "lockApplied" => &["emergencyLock"],
            "revokeApplied" => &["deviceRevoke"],
            "shutdown" => &["shutdown"],
            "profiles" => &["profilesList"],
            "sshKeys" => &["sshKeysList"],
            "hostKeys" => &["hostKeysList"],
            "rooms" => &["roomsList"],
            "network" => &["networkGet"],
            "approvalKeys" => &["approvalKeysList"],
            "configSaved" => &["hostKeyForget"],
            "execProfiles" => &["execProfilesList"],
            // Its action is `update`.
            "execProfileReview" => &["execProfileUpdate"],
            // These are about another operation than the request's (its ID is REQ), or they
            // need to know what the owner confirmed.
            "operationRunning" | "operationUnknown" | "shutdownForced" | "shutdownAbandoned" => &[],
            other => panic!("{other}"),
        }
    };
    let mut answered = 0;
    for (name, ok) in ok_results() {
        for (command, request) in one_of_each_command() {
            let reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
            let (inst, other) = (reply.instance_id, InstanceId::parse(BRIDGE).unwrap());
            let sent = SentRequest::of(&request);
            let fits = kinds(name).contains(&command);
            assert_eq!(
                sent.may_answer(inst, &reply.result),
                fits,
                "{command} {name}"
            );
            assert!(!sent.may_answer(other, &reply.result), "{command} {name}");
            let attempt = judge_reply(sent, reply);
            if fits {
                assert!(
                    matches!(&attempt, Attempt::Answered(ok) if ok.wire_name() == name),
                    "{command} {name}: {attempt:?}"
                );
                answered += 1;
            } else {
                let wrong = Attempt::Unconfirmed(AttemptProblem::WrongAnswer);
                assert_eq!(attempt, wrong, "{command} {name}");
            }
            for (from, to) in [(REQ, PAIR), (INST, BRIDGE)] {
                let mut reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
                if from == REQ {
                    reply.id = Some(RequestId::parse(to).unwrap());
                } else {
                    reply.instance_id = InstanceId::parse(to).unwrap();
                }
                let attempt = judge_reply(SentRequest::of(&request), reply);
                let expected = match (from, command) {
                    (REQ, _) => Attempt::Unconfirmed(AttemptProblem::OtherRequest),
                    (_, "operationGet") => Attempt::OperationLost,
                    _ => Attempt::Unconfirmed(AttemptProblem::OtherInstance),
                };
                assert_eq!(attempt, expected, "{command} {name}");
            }
        }
    }
    assert!(answered >= 14, "{answered}");

    // The same kind of success for another session, device or operation.
    for (cmd, ok) in [
        (
            r#"{"pairingCancel":{"sessionId":"<SESS>"}}"#,
            r#"{"pairingCancelled":{"sessionId":"<PAIR>"}}"#,
        ),
        (
            r#"{"deviceRevoke":{"deviceId":"<DEV>"}}"#,
            r#"{"revokeApplied":{"deviceId":"<DEV_LOW>","operationId":"<REQ>"}}"#,
        ),
        (
            r#"{"operationGet":{"operationId":"<SESS>"}}"#,
            r#"{"operationUnknown":{"operationId":"<DEV>"}}"#,
        ),
    ] {
        let reply = decode_response(ok_doc(&t(ok)).as_bytes()).unwrap();
        let attempt = judge_reply(SentRequest::of(&parse_request(&t(cmd))), reply);
        let wrong = Attempt::Unconfirmed(AttemptProblem::WrongAnswer);
        assert_eq!(attempt, wrong, "{cmd}");
    }
}

/// Every outcome with every command that starts an operation: it must be one of that command's.
/// So no failure is shared, and nobody can read another command's outcome.
#[test]
fn an_outcome_only_belongs_to_its_own_command() {
    let owner = |name: &str| match name {
        "lockSave" => "emergencyLock",
        "revoked" | "alreadyRevoked" => "deviceRevoke",
        "unlocked" | "stillLocked" | "stillLockedRestartUncertain" | "unlockSuperseded" => {
            "emergencyUnlock"
        }
        "pairingStarted" | "pairingStartFailed" => "pairingStart",
        "registeredAwaitingCollection"
        | "notRegistered"
        | "endedAndWithdrawn"
        | "notWithdrawn"
        | "approvalStopped" => "pairingApprove",
        "internal" => "any",
        other => panic!("{other}"),
    };
    let mut operations = 0;
    for (command, request) in one_of_each_command() {
        let Some(handle) = OperationHandle::of(&SentRequest::of(&request)) else {
            assert!(
                !["pairingStart", "pairingApprove", "deviceRevoke"].contains(&command)
                    && !command.starts_with("emergency"),
                "{command}"
            );
            continue;
        };
        operations += 1;
        for (name, outcome) in outcomes() {
            let (get, sent) = handle.request(RequestId::parse(SESS).unwrap());
            assert!(matches!(get.cmd, Command::OperationGet(_)));
            // `done_doc` is about the operation REQ, which is the handle's.
            let doc = done_doc(&outcome).replacen(REQ, SESS, 1);
            let reply = decode_response(doc.as_bytes()).unwrap();
            let status = OperationStatus::from(judge_reply(sent, reply));
            if [command, "any"].contains(&owner(name)) {
                assert!(
                    matches!(&status, OperationStatus::Done(d) if d.outcome.wire_name() == name),
                    "{command} {name}: {status:?}"
                );
            } else {
                let wrong = OperationStatus::NoAnswer(AttemptProblem::WrongAnswer);
                assert_eq!(status, wrong, "{command} {name}");
            }
            // The server uses the same handle, from the stored request. It only sends the same
            // outcomes, only for this operation, and only in its own run.
            let reply = decode_response(doc.as_bytes()).unwrap();
            let CommandResult::Ok(OkResult::OperationDone(done)) = &reply.result else {
                panic!("{doc}");
            };
            let (inst, other) = (reply.instance_id, InstanceId::parse(BRIDGE).unwrap());
            let asks = SentRequest::of(&get);
            let fits = [command, "any"].contains(&owner(name));
            let may = |sent: &SentRequest, run| sent.may_answer_done(run, &handle, &done.outcome);
            assert_eq!(may(&asks, inst), fits, "server: {command} {name}");
            assert!(!may(&asks, other), "{command} {name}");
            let mut other_operation = get.clone();
            other_operation.cmd = Command::OperationGet(OperationRef {
                operation_id: OperationId::parse(DEV).unwrap(),
            });
            assert!(!may(&SentRequest::of(&other_operation), inst));
            assert!(!may(&SentRequest::of(&request), inst));
            assert!(!asks.may_answer(inst, &reply.result));
            // Without the handle, an outcome can't be checked, so it is never accepted.
            let plain = judge_reply(SentRequest::of(&get), reply);
            assert!(!matches!(plain, Attempt::Answered(_)), "{command} {name}");
        }
    }
    assert_eq!(operations, 5);
}

fn reply_with(id: &str, result: &str) -> Response {
    let doc = resp_doc(result).replacen(REQ, id, 1);
    decode_response(doc.as_bytes()).unwrap()
}

/// Nothing clears an unknown transmission. `notLocked` and `shutdownFinished` in particular
/// never say that an earlier request didn't run: it may be the reason for them.
#[test]
fn an_unknown_earlier_transmission_is_never_cleared() {
    let unlock = || parse_request(r#"{"emergencyUnlock":{"expectedLockEpoch":4}}"#);
    let error = |code: &str| format!(r#"{{"error":{{"code":"{code}"}}}}"#);
    let accepted = || format!(r#"{{"ok":{{"accepted":{{"operationId":"{REQ}"}}}}}}"#);

    // Alone, `notLocked` means that this one started nothing.
    let mut action = Action::new(&unlock().cmd);
    let sent = SentRequest::of(&unlock());
    let transmission = action.begin(&sent).unwrap();
    transmission.finish(&sent, &reply_with(REQ, &error("notLocked")));
    assert_eq!(action.state(), ActionState::NotRun);

    // After a lost one, nothing in any later reply changes the state.
    for result in [error("notLocked"), error("lockEpochMismatch"), accepted()] {
        let mut action = Action::new(&unlock().cmd);
        let mut first = unlock();
        first.id = RequestId::parse(PAIR).unwrap();
        drop(action.begin(&SentRequest::of(&first)).unwrap());
        assert_eq!(action.state(), ActionState::Unconfirmed);
        let sent = SentRequest::of(&unlock());
        let transmission = action.begin(&sent).unwrap();
        transmission.finish(&sent, &reply_with(REQ, &result));
        assert_eq!(action.state(), ActionState::Unconfirmed, "{result}");
    }

    // A repeated ID: the reply could belong to either transmission.
    let mut action = Action::new(&unlock().cmd);
    for expected in [ActionState::NotRun, ActionState::Unconfirmed] {
        let sent = SentRequest::of(&unlock());
        let transmission = action.begin(&sent).unwrap();
        transmission.finish(&sent, &reply_with(REQ, &error("notLocked")));
        assert_eq!(action.state(), expected);
    }

    // Every reply that says nothing leaves it unknown: late, without an ID, from another run.
    for (id, instance, code) in [
        (Some(PAIR), INST, "notLocked"),
        (None, INST, "invalidRequest"),
        (Some(REQ), BRIDGE, "instanceChanged"),
        (Some(REQ), INST, "instanceChanged"),
        (Some(REQ), INST, "idConflict"),
        (Some(REQ), INST, "internal"),
        (Some(REQ), INST, "replyUnavailable"),
        (Some(REQ), INST, "newCode"),
    ] {
        let mut action = Action::new(&unlock().cmd);
        let sent = SentRequest::of(&unlock());
        let reply = Response {
            id: id.map(|id| RequestId::parse(id).unwrap()),
            instance_id: InstanceId::parse(instance).unwrap(),
            seq: SafeU64::new(42).unwrap(),
            result: CommandResult::Error(ErrorBody {
                code: serde_json::from_str(&format!("\"{code}\"")).unwrap(),
            }),
        };
        let transmission = action.begin(&sent).unwrap();
        transmission.finish(&sent, &reply);
        assert_eq!(action.state(), ActionState::Unconfirmed, "{code}");
    }

    // `shutdownFinished` is never "nothing happened", also for the first transmission.
    let force = |revision: u64| {
        parse_request(&format!(
            r#"{{"shutdownForce":{{"unsavedRevision":{revision},"uncertain":false,"protectionBehind":false,"missedRejections":{{"missing":0,"maybeMissing":0}},"shutdownFailed":false}}}}"#
        ))
    };
    let mut action = Action::force_shutdown();
    let sent = SentRequest::of(&force(6));
    let transmission = action.begin(&sent).unwrap();
    transmission.finish(&sent, &reply_with(REQ, &error("shutdownFinished")));
    assert_eq!(action.state(), ActionState::Unconfirmed);
    // Another confirmation is the same action, but another unlock or command isn't.
    assert!(action.covers(&SentRequest::of(&force(7))));
    assert!(action.begin(&SentRequest::of(&unlock())).is_err());
    let mut action = Action::new(&unlock().cmd);
    let other = parse_request(r#"{"emergencyUnlock":{"expectedLockEpoch":5}}"#);
    assert!(action.begin(&SentRequest::of(&other)).is_err());
    assert_eq!(action.state(), ActionState::NotSent);
    action.mark_unconfirmed();
    assert_eq!(action.state(), ActionState::Unconfirmed);
}

/// No error can carry a revision, or anything else, and no refusal of a force has one.
#[test]
fn no_error_can_contain_a_revision() {
    for code in ERROR_CODES.iter().chain(&["invalidRequest", "newCode"]) {
        for extra in [
            r#""unsavedRevision":6"#,
            r#""revision":6"#,
            r#""unsaved":{"revision":6}"#,
        ] {
            let body = format!(r#"{{"error":{{"code":"{code}",{extra}}}}}"#);
            let mut doc = resp_doc(&body);
            if *code == "invalidRequest" {
                doc = doc.replace(&format!(r#""id":"{REQ}""#), r#""id":null"#);
            }
            let parsed = decode_response(doc.as_bytes());
            assert_eq!(parsed.err(), Some(ProtoError::Schema), "{doc}");
        }
    }
    for (refusal, code) in [
        (ForceRefusal::InstanceChanged, "instanceChanged"),
        (ForceRefusal::NotShuttingDown, "notShuttingDown"),
        (ForceRefusal::NothingUnsaved, "nothingUnsaved"),
        (ForceRefusal::UnsavedChanged, "unsavedChanged"),
        (ForceRefusal::ShutdownFinished, "shutdownFinished"),
        (ForceRefusal::CannotReply, "replyUnavailable"),
        (ForceRefusal::StateUnclear, "internal"),
    ] {
        let frame = encode_response(&response(refusal.into_result())).unwrap();
        let exact = resp_doc(&format!(r#"{{"error":{{"code":"{code}"}}}}"#));
        assert_eq!(std::str::from_utf8(frame.as_bytes()).unwrap(), exact);
        assert!(!format!("{refusal} {refusal:?}").contains("evision"));
    }
}

/// Every name that two kinds of code share, with the same meaning in both, or kept apart by
/// where they are (see the module docs). A new shared name fails here.
#[test]
fn shared_code_names_are_the_documented_ones() {
    fn names<T: Copy>(all: &[T], name: fn(&T) -> &'static str) -> Vec<&'static str> {
        all.iter().map(name).collect()
    }
    let sets = [
        ("refused", names(RefusedCode::ALL, RefusedCode::as_str)),
        ("error", names(ErrorCode::ALL, ErrorCode::as_str)),
        (
            "notStarted",
            names(NotStartedReason::ALL, NotStartedReason::as_str),
        ),
        (
            "pairingStart",
            names(PairingStartFailure::ALL, PairingStartFailure::as_str),
        ),
        ("approval", names(ApprovalStop::ALL, ApprovalStop::as_str)),
        (
            "notSavedReason",
            names(NotSavedReason::ALL, NotSavedReason::as_str),
        ),
    ];
    let mut shared = Vec::new();
    for (i, (a, names)) in sets.iter().enumerate() {
        for (b, others) in &sets[i + 1..] {
            let both = names.iter().filter(|n| others.contains(n));
            shared.extend(both.map(|n| format!("{n}: {a}, {b}")));
        }
    }
    assert_eq!(
        shared,
        [
            "busy: refused, error",
            "instanceChanged: refused, error",
            "internal: refused, error",
        ]
    );
}

/// Each command's failures only accept their own codes. Anything else is unrecognized, which
/// says nothing and is never sent.
#[test]
fn typed_failures_only_know_their_own_codes() {
    let all: Vec<&str> = ErrorCode::ALL
        .iter()
        .map(|c| c.as_str())
        .chain(NotStartedReason::ALL.iter().map(|r| r.as_str()))
        .chain(PairingStartFailure::ALL.iter().map(|c| c.as_str()))
        .chain(ApprovalStop::ALL.iter().map(|c| c.as_str()))
        .chain(["newCode"])
        .collect();
    for code in all {
        let outcome = |name: &str| {
            let doc = done_doc(&format!(r#"{{"{name}":{{"code":"{code}"}}}}"#));
            let parsed = decode_response(doc.as_bytes()).unwrap();
            let sendable = encode_response(&parsed).is_ok();
            match parsed.result {
                CommandResult::Ok(OkResult::OperationDone(done)) => (done.outcome, sendable),
                other => panic!("{other:?}"),
            }
        };
        match outcome("approvalStopped") {
            (Outcome::ApprovalStopped(a), sendable) => {
                let known = ["lockedBeforeWrite", "pairingEndedBeforeWrite"].contains(&code);
                assert_eq!(a.code != ApprovalStop::Unrecognized, known, "{code}");
                assert_eq!(sendable, known, "{code}");
            }
            other => panic!("{other:?}"),
        }
        match outcome("pairingStartFailed") {
            (Outcome::PairingStartFailed(p), sendable) => {
                let known = [
                    "lockedDuringStart",
                    "otherSessionActive",
                    "previousPortBusy",
                    "shutdownDuringStart",
                    "setupFailed",
                    "nothingCanBeSaved",
                ];
                let known = known.contains(&code);
                assert_eq!(p.code != PairingStartFailure::Unrecognized, known, "{code}");
                assert_eq!(sendable, known, "{code}");
            }
            other => panic!("{other:?}"),
        }
    }
    // The shared failure is gone, and an unlock has no failure codes.
    for old in [
        r#"{"failed":{"code":"pairingChanged"}}"#,
        r#"{"unlockFailed":{"code":"lockSavePending"}}"#,
    ] {
        assert!(decode_response(done_doc(old).as_bytes()).is_err(), "{old}");
    }
}

// ---- repeated request IDs (appendix A15) -------------------------------------------------------

/// Every command with every other one, and each argument of each command changed.
#[test]
fn only_the_same_whole_command_is_the_same_request() {
    let all = commands();
    for (a, (_, stored)) in all.iter().enumerate() {
        let kept = StoredRequest::new(parse_request(stored));
        assert!(holds(&kept, &parse_request(stored).cmd), "{stored}");
        assert_eq!(kept.id().to_string(), REQ);
        for (b, (_, other)) in all.iter().enumerate() {
            let expected = if a == b {
                Repeat::Same
            } else {
                Repeat::Conflict
            };
            let other = parse_request(other);
            assert_eq!(kept.compare(&other), expected, "{stored} {other:?}");
        }
        let mut other_id = parse_request(stored);
        other_id.id = RequestId::parse(PAIR).unwrap();
        assert_eq!(kept.compare(&other_id), Repeat::OtherId);
        let mut other_instance = parse_request(stored);
        other_instance.instance_id = InstanceId::parse(BRIDGE).unwrap();
        assert_eq!(kept.compare(&other_instance), Repeat::OtherInstance);
    }
    let approve = |sas: &str, fp: &str, name: &str, platform: &str| {
        decode_request(approve_doc(sas, fp, name, platform).as_bytes()).unwrap()
    };
    let kept = StoredRequest::new(approve(SAS_MARK, FP, "Pixel", "android"));
    let other_fp = FP.replace("abc", "abd");
    for changed in [
        approve("987653", FP, "Pixel", "android"),
        approve(SAS_MARK, &other_fp, "Pixel", "android"),
        approve(SAS_MARK, FP, "pixel", "android"),
        approve(SAS_MARK, FP, "Pixel", "ios"),
    ] {
        assert_eq!(kept.compare(&changed), Repeat::Conflict);
    }
    let same = approve(SAS_MARK, FP, "Pixel", "android");
    assert_eq!(kept.compare(&same), Repeat::Same);

    // Nothing that is kept shows a SAS.
    assert_eq!(dump(&kept), "StoredRequest|StoredRequest");
    let sent = SentRequest::of(&same);
    let action = Action::new(&same.cmd);
    let handle = OperationHandle::of(&sent);
    for text in [dump(&sent), dump(&action), dump(&handle)] {
        assert!(
            !text.contains(SAS_MARK) && !text.contains("Pixel"),
            "{text}"
        );
    }
    // Nor does what is judged from a reply.
    let snapshot = parse_request(r#"{"snapshot":{}}"#);
    let reply = snapshot_response(parse_snapshot());
    let attempt = judge_reply(SentRequest::of(&snapshot), reply);
    assert!(matches!(attempt, Attempt::Answered(_)));
    assert!(!dump(&attempt).contains(SAS_MARK));
}

/// Once the code is wiped, a late repeat never starts anything, is never taken for the same
/// request, and is never reported as "not run".
#[test]
fn a_wiped_approval_code_leaves_only_what_a_late_repeat_needs() {
    let approve = |sas: &str| parse_approve(sas);
    let mut kept = StoredRequest::new(approve(SAS_MARK));
    let operation = kept.operation().unwrap();
    assert!(kept.has_code() && kept.command().is_some());
    assert_eq!(kept.compare(&approve(SAS_MARK)), Repeat::Same);
    assert_eq!(kept.compare(&approve("000000")), Repeat::Conflict);
    kept.wipe_code();
    kept.wipe_code();
    assert!(!kept.has_code() && kept.command().is_none());
    assert!(!dump(&kept).contains(SAS_MARK));
    // Neither the right code nor a wrong one can be told apart. There is no digest to try.
    for sas in [SAS_MARK, "000000"] {
        assert_eq!(kept.compare(&approve(sas)), Repeat::CannotCompare, "{sas}");
    }
    let mut other = approve(SAS_MARK);
    let Command::PairingApprove(a) = &mut other.cmd else {
        panic!()
    };
    a.shown.pairing_id = PairingId::parse(SESS).unwrap();
    assert_eq!(kept.compare(&other), Repeat::Conflict);
    let reject = t(r#"{"pairingReject":{"sessionId":"<SESS>","pairingId":"<PAIR>"}}"#);
    assert_eq!(kept.compare(&parse_request(&reject)), Repeat::Conflict);
    let mut other = approve(SAS_MARK);
    other.id = RequestId::parse(DEV).unwrap();
    assert_eq!(kept.compare(&other), Repeat::OtherId);
    other.instance_id = InstanceId::parse(BRIDGE).unwrap();
    assert_eq!(kept.compare(&other), Repeat::OtherInstance);

    // The reply to the late repeat says that the operation exists, and never "not run". The
    // outcome can still be asked for.
    let attempt = judge_reply(
        SentRequest::of(&approve(SAS_MARK)),
        decode_response(error_doc("idConflict").as_bytes()).unwrap(),
    );
    let conflict = AttemptProblem::Refusal(Refusal::Error(ErrorCode::IdConflict));
    assert_eq!(attempt, Attempt::Unconfirmed(conflict));
    assert_eq!(kept.operation(), Some(operation));
    let (question, _) = operation.request(RequestId::parse(SESS).unwrap());
    let outcome = Outcome::RegisteredAwaitingCollection(DeviceRef {
        device_id: DeviceId::parse(DEV).unwrap(),
    });
    let inst = InstanceId::parse(INST).unwrap();
    assert!(SentRequest::of(&question).may_answer_done(inst, &operation, &outcome));

    // Other commands have no code, so they can still be compared as a whole.
    for (name, cmd) in commands() {
        let mut kept = StoredRequest::new(parse_request(&cmd));
        assert_eq!(kept.has_code(), name == "pairingApprove");
        kept.wipe_code();
        let expected = match name {
            "pairingApprove" => Repeat::CannotCompare,
            _ => Repeat::Same,
        };
        assert_eq!(kept.compare(&parse_request(&cmd)), expected, "{name}");
    }
    assert_eq!(MAX_STORED_REQUESTS, 256);
}

fn parse_approve(sas: &str) -> Request {
    decode_request(approve_doc(sas, FP, "Pixel", "android").as_bytes()).unwrap()
}

/// Whether `kept` holds exactly `cmd`. An approval only shows its parts, never a `Command`.
fn holds(kept: &StoredRequest, cmd: &Command) -> bool {
    match (kept.command(), cmd) {
        (Some(StoredCommand::Approval(a)), Command::PairingApprove(p)) => {
            let s = &p.shown;
            (a.session_id(), a.pairing_id(), a.platform())
                == (s.session_id, s.pairing_id, s.platform)
                && a.sas() == s.sas.expose()
                && *a.device_spki_fingerprint() == s.device_spki_fingerprint
                && *a.device_name() == s.device_name
                && !format!("{a:?}").contains(s.sas.expose())
        }
        (Some(StoredCommand::Other(stored)), _) => {
            stored == cmd && !matches!(cmd, Command::PairingApprove(_))
        }
        (Some(StoredCommand::Approval(_)) | None, _) => false,
    }
}

fn approve_with_id(n: usize) -> Request {
    let mut request = parse_approve(SAS_MARK);
    request.id = RequestId::parse(&format!("{n:08x}-0000-4000-8000-000000000000")).unwrap();
    request
}

/// `cmd` (one of [`commands`]) with the request ID `n`.
fn request_with_id(cmd: &str, n: usize) -> Request {
    let mut request = parse_request(cmd);
    request.id = RequestId::parse(&format!("{n:08x}-0000-4000-8000-000000000000")).unwrap();
    request
}

fn lock_with_id(n: usize) -> Request {
    request_with_id(r#"{"emergencyLock":{}}"#, n)
}

fn revoke_with_id(n: usize) -> Request {
    request_with_id(&t(r#"{"deviceRevoke":{"deviceId":"<DEV>"}}"#), n)
}

/// The table never holds more than 256 approvals, starts and unlocks. It only evicts one whose
/// operation ended at least the replay window ago, the oldest first: never one that is running
/// or may still be repeated (appendix A27), whatever `now` the caller passes. A forced shutdown
/// and a second request with the same ID are never stored.
#[test]
fn stored_requests_are_bounded_and_never_evicted_inside_the_replay_window() {
    let start = std::time::Instant::now() + std::time::Duration::from_secs(1000);
    let at = |s: u64| start + std::time::Duration::from_secs(s);
    let id = |n: usize| approve_with_id(n).id;
    let window = REPLAY_WINDOW.as_secs();
    assert_eq!(window, 60);
    let mut table = StoredRequests::new();
    assert!(table.is_empty());
    for n in 0..MAX_STORED_REQUESTS {
        assert_eq!(table.insert(approve_with_id(n), at(0)), Ok(None), "{n}");
    }
    assert_eq!(table.len(), MAX_STORED_REQUESTS);
    let full = Err(NotStored::Full);
    // Full of operations that haven't ended: refused, and nothing is evicted, however late.
    let new = MAX_STORED_REQUESTS;
    for now in [at(1), at(1_000_000)] {
        assert_eq!(table.insert(approve_with_id(new), now), full);
    }
    assert_eq!(table.len(), MAX_STORED_REQUESTS);
    assert!(table.find(id(new), at(1)).is_none());
    for n in [0, 5, 255] {
        assert!(table.find(id(n), at(1)).is_some(), "{n}");
    }

    assert!(table.ended(id(9), at(3)));
    assert!(table.ended(id(5), at(2)));
    assert!(table.ended(id(5), at(9)), "a second end changes nothing");
    assert!(!table.ended(id(new), at(3)));
    // Ended, but inside the window: one second before its end, at its end, and just before the
    // window is over. A `now` from before the end (a stale one) is no later.
    let inside = [at(1), at(2), at(4), at(2 + window - 1), start];
    for now in inside {
        assert_eq!(table.insert(approve_with_id(new), now), full, "{now:?}");
        assert!(table.find(id(5), now).is_some());
    }
    // Just outside the window of the one that ended first, but not of the other.
    let outside = at(2 + window);
    assert_eq!(table.insert(approve_with_id(new), outside), Ok(Some(id(5))));
    assert!(table.find(id(5), outside).is_none());
    assert_eq!(table.insert(approve_with_id(new + 1), outside), full);
    // A stale `now` doesn't make the other one older, after a later one was seen.
    assert_eq!(table.insert(approve_with_id(new + 1), at(3)), full);
    assert_eq!(
        table.insert(approve_with_id(new + 1), at(3 + window)),
        Ok(Some(id(9)))
    );
    assert_eq!(table.insert(approve_with_id(new + 2), at(3 + window)), full);
    assert_eq!(table.len(), MAX_STORED_REQUESTS);
    // Long after, still nothing that is running is evicted.
    assert_eq!(table.insert(approve_with_id(new + 2), at(1_000_000)), full);

    assert_eq!(
        table.insert(approve_with_id(8), at(11)),
        Err(NotStored::SameId)
    );
    let force = parse_request(
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
    );
    assert_eq!(table.insert(force, at(11)), Err(NotStored::ForcedShutdown));
    assert!(!format!("{table:?}").contains(SAS_MARK));
}

/// A code is kept for the replay window after its operation ends, and no longer, whatever is
/// called. While its operation hasn't ended, it is kept until `MAX_CODE_AGE` after it was
/// stored: that is the limit if `ended` is never called (appendix A27). A stale `now` never
/// wipes a code early.
#[test]
fn codes_end_with_the_replay_window_or_the_maximum_age() {
    let start = std::time::Instant::now() + std::time::Duration::from_secs(1000);
    let at = |s: u64| start + std::time::Duration::from_secs(s);
    let id = |n: usize| approve_with_id(n).id;
    let (window, age) = (REPLAY_WINDOW.as_secs(), MAX_CODE_AGE.as_secs());
    assert_eq!((window, age), (60, 120));
    let mut table = StoredRequests::new();
    for n in 0..3 {
        assert_eq!(table.insert(approve_with_id(n), at(10)), Ok(None));
    }

    // Only an exact repeat is the same, and only within the window.
    assert!(table.ended(id(0), at(20)));
    let kept = table.find(id(0), at(20 + window - 1)).unwrap();
    assert!(kept.has_code());
    assert_eq!(kept.compare(&approve_with_id(0)), Repeat::Same);
    // A stale `now` doesn't wipe it.
    assert!(table.find(id(0), at(0)).unwrap().has_code());
    // Any call after the window wipes it, also one about another entry.
    assert!(table.find(id(1), at(20 + window)).is_some());
    let kept = table.find(id(0), at(20 + window)).unwrap();
    assert!(!kept.has_code() && kept.command().is_none());
    assert_eq!(kept.compare(&approve_with_id(0)), Repeat::CannotCompare);

    // One that hasn't ended keeps its code until the maximum age, then loses it, also with
    // `wipe_expired` alone. Ending it later doesn't bring the code back.
    table.wipe_expired(at(10 + age - 1));
    let kept = table.find(id(1), at(10 + age - 1)).unwrap();
    assert!(kept.has_code());
    assert_eq!(kept.compare(&approve_with_id(1)), Repeat::Same);
    table.wipe_expired(at(10 + age));
    for n in [1, 2] {
        let kept = table.find(id(n), at(0)).unwrap();
        assert!(!kept.has_code(), "{n}");
        assert_eq!(kept.compare(&approve_with_id(n)), Repeat::CannotCompare);
    }
    assert!(table.ended(id(1), at(10 + age)));
    assert!(!table.find(id(1), at(10 + age)).unwrap().has_code());
    // Without `ended`, the entry stays in the table, so its ID is never taken for new.
    assert_eq!(
        table.insert(approve_with_id(2), at(1_000_000)),
        Err(NotStored::SameId)
    );
}

/// Emergency locks and revocations are never refused because the table is full, also when the
/// part for the others is full of running operations, and when their own part is full of
/// running ones (appendices A15 and A27). Their own part evicts what ended first, then the
/// oldest. An evicted one is unknown, which never says "not run".
#[test]
fn locks_and_revocations_work_when_the_table_is_full() {
    let start = std::time::Instant::now() + std::time::Duration::from_secs(1000);
    let at = |s: u64| start + std::time::Duration::from_secs(s);
    let mut table = StoredRequests::new();
    for n in 0..MAX_STORED_REQUESTS {
        assert_eq!(table.insert(approve_with_id(n), at(0)), Ok(None), "{n}");
    }
    let new = MAX_STORED_REQUESTS;
    assert_eq!(
        table.insert(approve_with_id(new), at(0)),
        Err(NotStored::Full)
    );
    let first = 10_000;
    let urgent = |n: usize| match n % 2 {
        0 => lock_with_id(n),
        _ => revoke_with_id(n),
    };
    let max = MAX_LOCKS_AND_REVOCATIONS;
    // One second apart, all running.
    for n in first..first + max {
        let now = at((n - first) as u64);
        assert_eq!(table.insert(urgent(n), now), Ok(None), "{n}");
    }
    assert_eq!(table.len(), MAX_STORED_REQUESTS + max);
    // Full of running ones: the oldest goes.
    for n in first + max..first + max + 3 {
        let now = at((n - first) as u64);
        let evicted = Some(urgent(n - max).id);
        assert_eq!(table.insert(urgent(n), now), Ok(evicted), "{n}");
        assert!(table.find(urgent(n - max).id, now).is_none());
        let kept = table.find(urgent(n).id, now).unwrap();
        assert_eq!(kept.compare(&urgent(n)), Repeat::Same);
    }
    // One that has ended goes first, also inside the replay window and before older ones.
    let last = first + max + 2;
    let ended = urgent(last - 1).id;
    let now = at((last - first) as u64);
    assert!(table.ended(ended, now));
    assert_eq!(table.insert(urgent(last + 1), now), Ok(Some(ended)));
    // The approvals are still all there, and still full.
    assert_eq!(table.len(), MAX_STORED_REQUESTS + max);
    assert_eq!(
        table.insert(approve_with_id(new), now),
        Err(NotStored::Full)
    );
    assert!(table.find(approve_with_id(0).id, now).is_some());
    // IDs are unique across both parts.
    assert_eq!(table.insert(lock_with_id(0), now), Err(NotStored::SameId));
    assert_eq!(
        table.insert(approve_with_id(last), now),
        Err(NotStored::SameId)
    );
}

/// Only commands that start an operation are stored. Of those, only the ones that may get
/// `tooManyOperations` can ever be refused as full. Every command is tried, with an empty table
/// and with a full one.
#[test]
fn only_operations_are_stored_and_only_some_can_be_refused() {
    let start = std::time::Instant::now();
    let mut full = StoredRequests::new();
    for n in 0..MAX_STORED_REQUESTS {
        assert_eq!(full.insert(approve_with_id(n), start), Ok(None));
    }
    for (n, (name, cmd)) in commands().into_iter().enumerate() {
        let n = 100_000 + n;
        let mut empty = StoredRequests::new();
        let (when_empty, when_full) = match name {
            "pairingStart" | "pairingApprove" | "emergencyUnlock" => {
                (Ok(None), Err(NotStored::Full))
            }
            "emergencyLock" | "deviceRevoke" => (Ok(None), Ok(None)),
            "shutdownForce" | "shutdownAbandon" => (
                Err(NotStored::ForcedShutdown),
                Err(NotStored::ForcedShutdown),
            ),
            _ => (Err(NotStored::NoOperation), Err(NotStored::NoOperation)),
        };
        let stored = empty.insert(request_with_id(&cmd, n), start);
        assert_eq!(stored, when_empty, "{name}");
        let stored = full.insert(request_with_id(&cmd, n), start);
        assert_eq!(stored, when_full, "{name}");
        let refused = matches!(stored, Err(NotStored::Full));
        // S5-1: a configuration change is never stored, but the daemon's own limit on
        // running changes (shared with approvals) can refuse it.
        let config = name.starts_with("profile") && name != "profilesList"
            || [
                "sshKeyImport",
                "sshKeyRemove",
                "hostKeyApprove",
                "hostKeyForget",
                "roomRemove",
                "networkSet",
                "devicePermissionSet",
                "execProfileCreate",
                "execProfileUpdate",
                "execProfileReapprove",
                "execProfileDisable",
                "execProfileCwdLabelsSet",
            ]
            .contains(&name)
            || name.starts_with("approvalKey") && name != "approvalKeysList";
        assert_eq!(refused || config, may_be_too_many(&cmd), "{name}");
    }
}

/// Whether the design allows `tooManyOperations` for this command: a server may send it.
fn may_be_too_many(cmd: &str) -> bool {
    let request = parse_request(cmd);
    let result = CommandResult::NotStarted(NotStarted {
        reason: NotStartedReason::TooManyOperations,
    });
    SentRequest::of(&request).may_answer(request.instance_id, &result)
}

// ---- the unsaved state (appendices A15 and A16) ------------------------------------------------

fn unsaved_input() -> UnsavedInput<'static> {
    UnsavedInput {
        revision: 6,
        lock: LockInput {
            epoch: 4,
            number: 1,
            save: Some(SaveState::Pending),
        },
        revocations: vec![(DEV, UnsavedState::NotSaved)],
        running: vec![(OperationKind::LockSave, 1)],
        saving_stopped: false,
        concerns: ShutdownConcerns::default(),
        store_closed: false,
        oldest_operation: Some(std::time::Duration::from_secs(71)),
        oldest_read: None,
        exit_blockers: vec![ExitBlocker::Unsaved, ExitBlocker::OperationsRunning],
        store_closing_for: None,
    }
}

fn unsaved_over_the_wire(input: &UnsavedInput<'_>) -> UnsavedView {
    match over_the_wire(OkResult::shutdown(Lifecycle::Draining, input)) {
        OkResult::Shutdown(view) => view.unsaved,
        other => panic!("{other:?}"),
    }
}

/// `(locks, revocations, total, pending, notSaved, unknown)`.
fn numbers(c: &UnsavedCounts) -> (u64, u64, u64, u64, u64, u64) {
    let states = (c.pending(), c.not_saved(), c.unknown());
    (
        c.locks(),
        c.revocations(),
        c.total(),
        states.0,
        states.1,
        states.2,
    )
}

#[test]
fn unsaved_details_count_everything_and_list_at_most_fifty() {
    use UnsavedState::*;
    let ids: Vec<String> = (0..200).map(sendable_id).collect();
    for lock in [None, Some(SaveState::Unknown)] {
        for n in [0, 1, 48, 49, 50, 51, 200] {
            let mut input = unsaved_input();
            input.lock.save = lock;
            // In reverse, and with every state.
            input.revocations = (0..n)
                .rev()
                .map(|i| (ids[i].as_str(), UnsavedState::ALL[i % 3]))
                .collect();
            let view = unsaved_over_the_wire(&input);
            let locks = usize::from(lock.is_some());
            let total = n + locks;
            assert_eq!(view.reported_count(), total as u64);
            let details = view.details().unwrap();
            let c = numbers(details.counts());
            assert_eq!((c.0, c.1, c.2), (locks as u64, n as u64, total as u64));
            let of = |r: usize| (0..n).filter(|i| i % 3 == r).count();
            let states = (of(0) as u64, of(1) as u64, (of(2) + locks) as u64);
            assert_eq!((c.3, c.4, c.5), states);

            let items = details.items();
            assert_eq!(items.len(), total.min(UNSAVED_ITEMS_MAX));
            assert_eq!(details.items_omitted(), (total - items.len()) as u64);
            // The lock is first, so it is never the one that is left out. It has no device.
            for (i, item) in items.iter().enumerate() {
                if i < locks {
                    assert_eq!(item.kind(), Some(UnsavedKind::Lock));
                    assert_eq!((item.device_id(), item.state()), (None, Unknown));
                } else {
                    assert_eq!(item.kind(), Some(UnsavedKind::Revocation));
                    let id = item.device_id().unwrap().to_string();
                    assert_eq!(id, ids[i - locks], "lock {lock:?}, {n} revocations");
                    assert_eq!(item.state(), UnsavedState::ALL[(i - locks) % 3]);
                }
            }
        }
    }
    // One more than the limit is refused, also if it's only in the list.
    let item = t(r#"{"kind":"revocation","deviceId":"<DEV>","state":"pending"}"#);
    let doc = |n: usize| {
        let items = vec![item.as_str(); n].join(",");
        let shutdown = format!(
            r#"{{"shutdown":{{"lifecycle":"draining","emergency":{{"locked":true,"lockEpoch":4,"lockNumber":"1","persistence":"pending"}},"unsaved":{UNSAVED},"adminChannel":{ADMIN_CHANNEL}}}}}"#
        );
        let start = shutdown.find(r#""items":["#).unwrap() + r#""items":["#.len();
        let end = shutdown.find(r#"],"itemsOmitted""#).unwrap();
        ok_doc(&t(&format!(
            "{}{items}{}",
            &shutdown[..start],
            &shutdown[end..]
        )))
    };
    assert!(decode_response(doc(50).as_bytes()).is_ok());
    assert!(decode_response(doc(51).as_bytes()).is_err());
}

/// Odd daemon data never fails, hides nothing, and is the same in every order.
#[test]
fn odd_unsaved_data_is_counted_and_never_hides_the_rest() {
    use UnsavedState::*;
    let entries = [
        (DEV, Pending),
        (DEV, Unknown),
        (DEV, NotSaved),
        (DEV_LOW, Pending),
        ("not-an-id", NotSaved),
        ("", Unknown),
    ];
    let mut reference = None;
    for order in permutations(entries.len()) {
        let mut input = unsaved_input();
        input.revocations = order.iter().map(|i| entries[*i]).collect();
        let view = unsaved_over_the_wire(&input);
        let details = view.details().expect("consistent");
        // All seven are counted: the two bad IDs and the two repeats are only omitted.
        assert_eq!(numbers(details.counts()), (1, 6, 7, 3, 2, 2));
        assert_eq!((details.items().len(), details.items_omitted()), (3, 4));
        // A repeated ID shows the state that promises the least.
        let shown = details.items().iter();
        let shown: Vec<_> = shown.map(|i| (i.device_id(), i.state())).collect();
        let id = |id| Some(DeviceId::parse(id).unwrap());
        let expected = [(None, Pending), (id(DEV_LOW), Pending), (id(DEV), Unknown)];
        assert_eq!(shown, expected, "{order:?}");
        assert_eq!(reference.get_or_insert(view.clone()), &view, "{order:?}");
    }

    // A bad item doesn't turn a snapshot into a smaller one, or hide the lock.
    let mut input = snapshot_input();
    input.unsaved.revocations = entries.to_vec();
    let OkResult::Snapshot(s) = over_the_wire(OkResult::snapshot(&input)) else {
        panic!("not the full snapshot");
    };
    assert!(s.lock().locked);
    assert_eq!(s.unsaved.reported_count(), 7);

    // Operations: repeated kinds are added up, 0 is nothing, and a number that can't be sent
    // is unknown, not 0 and not a wrong number.
    let mut input = unsaved_input();
    let max = MAX_SAFE_INTEGER as usize;
    input.running = vec![
        (OperationKind::Unlock, 2),
        (OperationKind::Approval, usize::MAX),
        (OperationKind::UpdateRecord, 0),
        (OperationKind::Unlock, 3),
        (OperationKind::RejectionRecord, max),
        (OperationKind::ShutdownRetry, max),
        (OperationKind::ShutdownRetry, 1),
        (OperationKind::Approval, usize::MAX),
    ];
    input.exit_blockers = [ExitBlocker::ALL, ExitBlocker::ALL].concat();
    let view = unsaved_over_the_wire(&input);
    let running = view.details().unwrap().running_operations().iter();
    let running: Vec<_> = running.map(|r| (r.kind().unwrap(), r.count())).collect();
    assert_eq!(
        running,
        [
            (OperationKind::Approval, None),
            (OperationKind::RejectionRecord, Some(MAX_SAFE_INTEGER)),
            (OperationKind::ShutdownRetry, None),
            (OperationKind::Unlock, Some(5)),
        ]
    );
    let blockers: Vec<_> = view.observed().unwrap().exit_blockers().collect();
    assert_eq!(blockers.len(), ExitBlocker::ALL.len());
    assert!(blockers.iter().all(Option::is_some));

    // Times: none is `None`, and so is one that can't be sent. 0 is 0.
    for (age, sent) in [
        (None, None),
        (Some(std::time::Duration::MAX), None),
        (Some(std::time::Duration::ZERO), Some(0)),
        (
            Some(std::time::Duration::from_millis(MAX_SAFE_INTEGER)),
            Some(MAX_SAFE_INTEGER),
        ),
    ] {
        let mut input = unsaved_input();
        input.oldest_operation = age;
        let view = unsaved_over_the_wire(&input);
        let shown = view.observed().unwrap().oldest_operation();
        assert_eq!(
            shown.map(|d| d.as_millis()),
            sent.map(u128::from),
            "{age:?}"
        );
    }
    // A revision that can't be sent stays at the limit, which can't be forced.
    for revision in [MAX_SAFE_INTEGER, MAX_SAFE_INTEGER + 1, u64::MAX] {
        let mut input = unsaved_input();
        input.revision = revision;
        let view = unsaved_over_the_wire(&input);
        assert!(view.revision().is_exhausted(), "{revision}");
    }

    // A server can't send only the totals any more. Received ones are unknown, not empty, and
    // a count of 0 isn't "none" or "saved".
    for count in [0, 5] {
        let totals = format!(
            r#"{{"revision":6,"count":{count},"savingStopped":null,"uncertain":false,"protectionBehind":false,"missedRejections":{{"missing":0,"maybeMissing":0}},"storeClosed":false,"shutdownFailed":false,"details":null,"observed":null}}"#
        );
        let doc = state_doc("shutdown", "closed", (false, "null"), &totals);
        let state = parse_state(&doc);
        assert_eq!(state.unsaved.details().err(), Some(NoDetails::Unknown));
        assert!(state.unsaved.observed().is_none());
        assert_eq!(state.unsaved.reported_count(), count);
        assert_eq!(state.meaning, ShutdownMeaning::Unclear, "{count}");
    }
}

// ---- the lock, the unsaved changes and saving (appendix A20) -----------------------------------

/// The four lifecycles that say the store has closed (appendix A29, 4.1).
const CLOSED_LIFECYCLES: [Lifecycle; 4] = [
    Lifecycle::Closed,
    Lifecycle::ClosedProtectionBehind,
    Lifecycle::ClosedSavingFailed,
    Lifecycle::ClosedUnsaved,
];

/// A state reply of each kind, from text. A closed lifecycle gets `"storeClosed":true`, as the
/// daemon sends it. [`state_doc_raw`] keeps the text as it is.
fn state_doc(kind: &str, lifecycle: &str, lock: (bool, &str), unsaved: &str) -> String {
    let closed = lifecycle.starts_with("closed");
    let unsaved = match closed {
        true => unsaved.replacen(r#""storeClosed":false"#, r#""storeClosed":true"#, 1),
        false => unsaved.to_owned(),
    };
    state_doc_raw(kind, lifecycle, lock, &unsaved)
}

fn state_doc_raw(kind: &str, lifecycle: &str, lock: (bool, &str), unsaved: &str) -> String {
    let (locked, persistence) = lock;
    let emergency = format!(
        r#"{{"locked":{locked},"lockEpoch":4,"lockNumber":"1","persistence":{persistence}}}"#
    );
    let state = match kind {
        "snapshot" => {
            let rest = SNAPSHOT.find(r#","pairing""#).unwrap();
            let start = SNAPSHOT.find(r#""mode""#).unwrap();
            let end = SNAPSHOT.find(r#","emergency""#).unwrap();
            let tail = SNAPSHOT.find(r#","unsaved""#).unwrap();
            format!(
                r#"{{"lifecycle":"{lifecycle}",{},"emergency":{emergency}{},"unsaved":{unsaved},"adminChannel":{ADMIN_CHANNEL}}}"#,
                &SNAPSHOT[start..end],
                &SNAPSHOT[rest..tail]
            )
        }
        _ => {
            format!(
                r#"{{"lifecycle":"{lifecycle}","emergency":{emergency},"unsaved":{unsaved},"adminChannel":{ADMIN_CHANNEL}}}"#
            )
        }
    };
    ok_doc(&t(&format!(r#"{{"{kind}":{state}}}"#)))
}

const STATE_KINDS: [&str; 3] = ["snapshot", "snapshotMinimal", "shutdown"];

struct State {
    lock: LockView,
    meaning: ShutdownMeaning,
    unsaved: UnsavedView,
}

fn parse_state(doc: &str) -> State {
    let reply = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{e}: {doc}"));
    let (lock, meaning, unsaved) = match &reply.result {
        CommandResult::Ok(OkResult::Snapshot(s)) => (s.lock(), s.shutdown_meaning(), &s.unsaved),
        CommandResult::Ok(OkResult::SnapshotMinimal(s)) => {
            (s.lock(), s.shutdown_meaning(), &s.unsaved)
        }
        CommandResult::Ok(OkResult::Shutdown(s)) => (s.lock(), s.shutdown_meaning(), &s.unsaved),
        other => panic!("{other:?}"),
    };
    State {
        lock,
        meaning,
        unsaved: unsaved.clone(),
    }
}

/// Whether this state reply gives a warning that the owner could confirm.
fn warning_of(kind: &str, doc: &str) -> Result<(), NoWarning> {
    let cmd = match kind {
        "shutdown" => r#"{"shutdown":{}}"#,
        _ => r#"{"snapshot":{}}"#,
    };
    let reply = decode_response(doc.as_bytes()).unwrap();
    let sent = SentRequest::of(&parse_request(cmd));
    ForceWarning::new(&sent, &reply, std::time::Instant::now()).map(drop)
}

/// Every lock flag with every save state and every unsaved lock item, in each state reply. The
/// flag always stays. Only the combinations that the daemon can have are believed.
#[test]
fn a_contradictory_lock_is_unclear_and_never_changes_the_flag() {
    use LockPersistence::{Known, NotLocked, Unclear};
    let saves = [
        ("null", None),
        (r#""pending""#, Some(SaveState::Pending)),
        (r#""saved""#, Some(SaveState::Saved)),
        (r#""notSaved""#, Some(SaveState::NotSaved)),
        (r#""unknown""#, Some(SaveState::Unknown)),
        (
            r#""savedRollbackProtectionBehind""#,
            Some(SaveState::SavedRollbackProtectionBehind),
        ),
        // From a newer daemon: unknown, and never as another state.
        (r#""savedTwice""#, Some(SaveState::Unknown)),
    ];
    let items = ["none", "pending", "notSaved", "unknown"];
    let mut unclear = 0;
    for kind in STATE_KINDS {
        for locked in [true, false] {
            for (text, save) in saves {
                for item in items {
                    let unsaved = unsaved_with_lock(item);
                    let doc = state_doc(kind, "draining", (locked, text), &unsaved);
                    let state = parse_state(&doc);
                    assert!(state.unsaved.details().is_ok(), "{unsaved}");
                    assert_eq!(state.lock.locked, locked, "{doc}");
                    // Written out: what the daemon can have.
                    let expected = match (locked, save, item) {
                        (false, None, "none") => NotLocked,
                        (true, Some(SaveState::Pending), "pending")
                        | (true, Some(SaveState::NotSaved), "notSaved")
                        | (true, Some(SaveState::Unknown), "unknown")
                        | (
                            true,
                            Some(SaveState::Saved | SaveState::SavedRollbackProtectionBehind),
                            "none",
                        ) => Known(save.unwrap()),
                        (true, None, _) => Unclear(UnclearLock::NoPersistence),
                        _ => Unclear(UnclearLock::Contradiction),
                    };
                    assert_eq!(state.lock.persistence, expected, "{doc}");
                    let warning = match expected {
                        Unclear(why) => Err(NoWarning::UnclearLock(why)),
                        Known(_) | NotLocked => Ok(()),
                    };
                    unclear += usize::from(warning.is_err());
                    assert_eq!(warning_of(kind, &doc), warning, "{doc}");
                }
            }
        }
    }
    // Of 7 saves * 4 items, 6 are known when locked and 1 when not.
    assert_eq!(unclear, 3 * (2 * 7 * 4 - 6 - 1));

    // Without details, "saved" isn't believed, whatever the count is. Less certain states are.
    for kind in STATE_KINDS {
        for (text, save) in saves {
            for count in [0, 1] {
                let unsaved = format!(
                    r#"{{"revision":6,"count":{count},"savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{{"missing":0,"maybeMissing":0}},"storeClosed":false,"shutdownFailed":false,"details":null,"observed":null}}"#
                );
                let doc = state_doc(kind, "closed", (true, text), &unsaved);
                let state = parse_state(&doc);
                let expected = match (save, count) {
                    (None, _) => Unclear(UnclearLock::NoPersistence),
                    (Some(SaveState::Saved | SaveState::SavedRollbackProtectionBehind), _) => {
                        Unclear(UnclearLock::NoDetails)
                    }
                    (Some(_), 0) => Unclear(UnclearLock::Contradiction),
                    (Some(save), _) => Known(save),
                };
                assert!(state.lock.locked);
                assert_eq!(state.lock.persistence, expected, "{doc}");
                assert_eq!(state.meaning, ShutdownMeaning::Unclear, "{doc}");
                let doc = state_doc(kind, "draining", (true, text), &unsaved);
                let missing = NoWarning::NoDetails(NoDetails::Unknown);
                assert_eq!(warning_of(kind, &doc), Err(missing));
            }
        }
        // Details that contradict themselves.
        let broken = t(UNSAVED).replacen(r#""locks":1"#, r#""locks":0"#, 1);
        let doc = state_doc(kind, "draining", (true, r#""pending""#), &broken);
        let state = parse_state(&doc);
        assert!(state.lock.locked);
        let inconsistent = Unclear(UnclearLock::InconsistentDetails);
        assert_eq!(state.lock.persistence, inconsistent);
        assert!(warning_of(kind, &doc).is_err());
        // A lock that says "closed, nothing unsaved" can't be right with an unsaved save state.
        let none = unsaved_with("none", false);
        let doc = state_doc(kind, "closed", (true, r#""notSaved""#), &none);
        assert_eq!(parse_state(&doc).meaning, ShutdownMeaning::Unclear);
        let doc = state_doc(kind, "closed", (true, r#""saved""#), &none);
        let closed = ShutdownMeaning::ClosedClean;
        assert_eq!(parse_state(&doc).meaning, closed);
        // An unknown lifecycle doesn't hide the lock either.
        let doc = state_doc(kind, "stopped-2", (true, r#""saved""#), &none);
        let state = parse_state(&doc);
        assert!(state.lock.locked);
        assert_eq!(state.lock.persistence, Known(SaveState::Saved));
        assert_eq!(state.meaning, ShutdownMeaning::Unclear);
    }
}

/// Consistent details, with a revocation that isn't saved and, if it isn't "none", this lock.
fn unsaved_with_lock(item: &str) -> String {
    unsaved_with(item, true)
}

fn unsaved_with(item: &str, revocation: bool) -> String {
    let n = |is: bool| u32::from(is);
    let (lock, revoked) = (item != "none", n(revocation));
    let count = n(lock) + revoked;
    let mut items = Vec::new();
    if lock {
        items.push(format!(
            r#"{{"kind":"lock","deviceId":null,"state":"{item}"}}"#
        ));
    }
    if revocation {
        items.push(t(
            r#"{"kind":"revocation","deviceId":"<DEV>","state":"notSaved"}"#,
        ));
    }
    format!(
        r#"{{"revision":6,"count":{count},"savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{{"missing":0,"maybeMissing":0}},"storeClosed":false,"shutdownFailed":false,"details":{{"counts":{{"locks":{},"revocations":{revoked},"count":{count},"pending":{},"notSaved":{},"unknown":{}}},"items":[{}],"itemsOmitted":0,"runningOperations":[]}},"observed":{{"oldestOperationMs":null,"oldestReadMs":null,"exitBlockers":[],"stuckAfterMs":null}}}}"#,
        n(lock),
        n(item == "pending"),
        revoked + n(item == "notSaved"),
        n(item == "unknown"),
        items.join(",")
    )
}

/// The server has one source, so what it sends is never contradictory, in any reply.
#[test]
fn a_server_always_sends_a_lock_that_fits_its_unsaved_item() {
    let saves = SaveState::ALL.iter().copied().map(Some).chain([None]);
    for save in saves {
        let mut input = snapshot_input();
        input.unsaved.lock.save = save;
        let mut minimal = snapshot_input();
        minimal.unsaved = input.unsaved.clone();
        minimal.mode = Mode::Unrecognized;
        for result in [
            OkResult::snapshot(&input),
            OkResult::snapshot(&minimal),
            OkResult::shutdown(Lifecycle::Running, &input.unsaved),
        ] {
            let frame = encode_response(&response(CommandResult::Ok(result))).unwrap();
            let state = parse_state(std::str::from_utf8(frame.as_bytes()).unwrap());
            assert_eq!(state.lock.locked, save.is_some());
            let expected = save.map_or(LockPersistence::NotLocked, LockPersistence::Known);
            assert_eq!(state.lock.persistence, expected);
            let item = match save {
                Some(SaveState::Pending) => Some(UnsavedState::Pending),
                Some(SaveState::NotSaved) => Some(UnsavedState::NotSaved),
                Some(SaveState::Unknown) => Some(UnsavedState::Unknown),
                Some(SaveState::Saved | SaveState::SavedRollbackProtectionBehind) | None => None,
            };
            let details = state.unsaved.details().unwrap();
            let lock = details.items().iter();
            let mut lock = lock.filter(|i| i.kind() == Some(UnsavedKind::Lock));
            assert_eq!(lock.next().map(UnsavedItem::state), item, "{save:?}");
            assert_eq!(lock.next(), None);
        }
    }
}

/// The epoch is a JSON number and the number is a JSON string, so neither decodes as the other.
#[test]
fn a_lock_number_is_never_an_epoch() {
    let unlock = |epoch: &str| {
        let cmd = format!(r#"{{"emergencyUnlock":{{"expectedLockEpoch":{epoch}}}}}"#);
        decode_request(req_doc(&cmd).as_bytes())
    };
    assert!(unlock("4").is_ok());
    assert_eq!(unlock(r#""4""#).err(), Some(ProtoError::Schema));
    let named = req_doc(r#"{"emergencyUnlock":{"lockNumber":"4"}}"#);
    assert!(decode_request(named.as_bytes()).is_err());

    // Swapped fields don't decode, in every reply that has both.
    let replies = [
        minimal_doc(r#""running""#, r#""pending""#, UNSAVED),
        ok_doc(
            r#"{"lockApplied":{"lockEpoch":4,"lockNumber":"1","connectionsCut":2,"persistence":"pending"}}"#,
        ),
        done_doc(r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"saved":{}}}}"#),
    ];
    for doc in &replies {
        assert!(decode_response(doc.as_bytes()).is_ok(), "{doc}");
        for (from, to) in [
            (r#""lockEpoch":4"#, r#""lockEpoch":"4""#),
            (r#""lockEpoch":4"#, r#""lockEpoch":null"#),
            (r#""lockNumber":"1""#, r#""lockNumber":1"#),
            (r#""lockNumber":"1","#, ""),
        ] {
            let swapped = doc.replace(from, to);
            assert_ne!(&swapped, doc);
            assert!(decode_response(swapped.as_bytes()).is_err(), "{swapped}");
        }
    }
    // The frozen reply still has only the epoch.
    assert!(!FIRST_REPLIES.iter().any(|(_, d)| d.contains("lockNumber")));

    // Odd numbers are unknown. They never hide the lock, and never become another number.
    for (text, shown) in [
        (r#""0""#, Some(0)),
        (r#""9007199254740991""#, Some(MAX_SAFE_INTEGER)),
        (r#""9007199254740992""#, None),
        (r#""01""#, None),
        (r#""+1""#, None),
        (r#"" 1""#, None),
        (r#""""#, None),
        (r#""four""#, None),
        ("null", None),
    ] {
        let doc = replies[0].replace(r#""lockNumber":"1""#, &format!(r#""lockNumber":{text}"#));
        let lock = parse_state(&doc).lock;
        assert!(lock.locked);
        assert_eq!(lock.number.for_display(), shown, "{text}");
        assert_eq!(lock.epoch.to_daemon(), 4);
    }
    // Different values, sent as each of them.
    let mut input = unsaved_input();
    (input.lock.epoch, input.lock.number) = (1 << 51, 7);
    let frame = encode_response(&response(CommandResult::Ok(OkResult::shutdown(
        Lifecycle::Running,
        &input,
    ))));
    let frame = frame.unwrap();
    let text = std::str::from_utf8(frame.as_bytes()).unwrap();
    assert!(
        text.contains(r#""lockEpoch":2251799813685248,"lockNumber":"7""#),
        "{text}"
    );
}

/// The flag and the blocker are separate. Nothing in any reply says that saving works: not
/// `false`, not a missing flag, and not an unknown or missing blocker.
#[test]
fn nothing_ever_says_that_saving_works() {
    let blocked = r#"["operationsRunning","unsaved"]"#;
    let stopped = r#"["savingStopped","unsaved"]"#;
    let unknown = r#"["savingIsFine"]"#;
    for kind in STATE_KINDS {
        for lifecycle in ["running", "draining", "closing"] {
            for (flag, blockers, expected) in [
                ("true", stopped, SavingStopped::Stopped),
                // Nothing is unsaved, or it is running normally: no blocker, but still stopped.
                ("true", "[]", SavingStopped::Stopped),
                ("true", unknown, SavingStopped::Stopped),
                ("false", blocked, SavingStopped::NotReported),
                ("false", "[]", SavingStopped::NotReported),
                ("false", unknown, SavingStopped::NotReported),
                // A contradiction.
                ("false", stopped, SavingStopped::Unknown),
                ("null", "[]", SavingStopped::Unknown),
                ("null", unknown, SavingStopped::Unknown),
                (r#""no""#, "[]", SavingStopped::Unknown),
            ] {
                let unsaved = t(UNSAVED)
                    .replace(
                        r#""savingStopped":false"#,
                        &format!(r#""savingStopped":{flag}"#),
                    )
                    .replace(blocked, blockers);
                let doc = state_doc(kind, lifecycle, (true, r#""pending""#), &unsaved);
                let state = parse_state(&doc);
                assert_eq!(state.unsaved.saving_stopped(), expected, "{doc}");
                // It never hides the lock, or its save state.
                assert!(state.lock.locked);
                let pending = LockPersistence::Known(SaveState::Pending);
                assert_eq!(state.lock.persistence, pending);
                // By itself, it neither allows nor prevents a forced shutdown.
                let warning = warning_of(kind, &doc);
                assert_eq!(warning.is_ok(), lifecycle != "running", "{doc}");
            }
            // A missing flag or another type isn't a state at all.
            for wrong in ["", r#""savingStopped":0,"#, r#""savingStopped":{},"#] {
                let unsaved = t(UNSAVED).replace(r#""savingStopped":false,"#, wrong);
                let doc = state_doc(kind, lifecycle, (true, r#""pending""#), &unsaved);
                let parsed = decode_response(doc.as_bytes());
                assert_eq!(parsed.err(), Some(ProtoError::Schema), "{wrong}");
            }
        }
    }
    // The server sends both, each from its own value.
    for flag in [false, true] {
        for blocker in [false, true] {
            let mut input = unsaved_input();
            input.saving_stopped = flag;
            input.exit_blockers = vec![ExitBlocker::Unsaved];
            if blocker {
                input.exit_blockers.push(ExitBlocker::SavingStopped);
            }
            let view = unsaved_over_the_wire(&input);
            let text = serde_json::to_string(&view).unwrap();
            assert!(text.contains(&format!(r#""savingStopped":{flag}"#)));
            assert_eq!(text.contains(r#"["savingStopped","unsaved"]"#), blocker);
        }
    }
    // Only the three known values. The text of an error has no place.
    let doc = |outcome: &str, kind: &str| {
        let none = r#""storeError":"none""#;
        done_doc(outcome).replace(none, &format!(r#""storeError":{kind}"#))
    };
    let outcome = r#"{"stillLocked":{}}"#;
    for (kind, expected) in [
        (r#""none""#, StoreErrorKind::None),
        (r#""notPermanent""#, StoreErrorKind::NotPermanent),
        (r#""permanent""#, StoreErrorKind::Permanent),
        (r#""unknown""#, StoreErrorKind::Unknown),
        (r#""fixed""#, StoreErrorKind::Unknown),
    ] {
        let parsed = decode_response(doc(outcome, kind).as_bytes()).unwrap();
        let CommandResult::Ok(OkResult::OperationDone(done)) = parsed.result else {
            panic!()
        };
        assert_eq!(done.store_error, expected);
    }
    let text = doc(outcome, r#"{"permanent":{"text":"HKCU\\x"}}"#);
    assert!(decode_response(text.as_bytes()).is_err());
    // Saved and permanent are separate facts, but a hint to try again never fits a permanent
    // error.
    let behind = r#"{"lockSave":{"lockEpoch":4,"lockNumber":"1","result":{"savedRollbackProtectionBehind":{}}}}"#;
    let hint = r#"{"notRegistered":{"retry":"checkSnapshot"}}"#;
    let never = r#"{"notRegistered":{"retry":"never"}}"#;
    for (outcome, kind, decodes) in [
        (behind, r#""permanent""#, true),
        (never, r#""permanent""#, true),
        (hint, r#""notPermanent""#, true),
        (hint, r#""permanent""#, false),
    ] {
        let parsed = decode_response(doc(outcome, kind).as_bytes());
        assert_eq!(parsed.is_ok(), decodes, "{outcome} {kind}");
    }
}

/// `StartRefusal::SavingStopped`. The daemon checks it before it accepts a start, and its tests
/// show that such a refusal opens, closes and saves nothing (appendix A30 (f)). So `notStarted`
/// with it says "not run" for `pairingStart`, and no other command may get it. After the start
/// was accepted, it is an outcome, which is never "not run".
#[test]
fn a_start_that_saving_stopped_is_precise_and_never_invites_a_retry() {
    let judge = |cmd: &str, reply: &str| {
        let reply = decode_response(reply.as_bytes()).unwrap();
        judge_reply(SentRequest::of(&parse_request(cmd)), reply)
    };
    let refusal = Refusal::NotStarted(NotStartedReason::SavingStopped);
    let refused = not_started_doc("savingStopped");
    let not_allowed = AttemptProblem::NotAllowed(refusal);
    let inst = InstanceId::parse(INST).unwrap();
    let mut starts = 0;
    for (name, request) in one_of_each_command() {
        let sent = SentRequest::of(&request);
        let result = CommandResult::NotStarted(NotStarted {
            reason: NotStartedReason::SavingStopped,
        });
        let start = name == "pairingStart";
        starts += usize::from(start);
        assert_eq!(sent.may_answer(inst, &result), start, "{request:?}");
        let attempt = judge_reply(sent, decode_response(refused.as_bytes()).unwrap());
        if start {
            assert!(
                matches!(&attempt, Attempt::NotRun(n) if n.refusal() == refusal),
                "{attempt:?}"
            );
        } else {
            assert_eq!(attempt, Attempt::Unconfirmed(not_allowed), "{request:?}");
        }
    }
    assert_eq!(starts, 1);
    let start = judge(r#"{"pairingStart":{}}"#, &refused);
    assert!(matches!(&start, Attempt::NotRun(n) if n.refusal() == refusal));
    // Not as an error code either.
    let as_error = judge(r#"{"pairingStart":{}}"#, &error_doc("savingStopped"));
    let unknown = AttemptProblem::Refusal(Refusal::Error(ErrorCode::Unrecognized));
    assert_eq!(as_error, Attempt::Unconfirmed(unknown));
    // After it was accepted, it's an outcome, which is never "not run".
    let start = parse_request(r#"{"pairingStart":{}}"#);
    let handle = OperationHandle::of(&SentRequest::of(&start)).unwrap();
    let (_, sent) = handle.request(RequestId::parse(SESS).unwrap());
    let outcome = r#"{"pairingStartFailed":{"code":"nothingCanBeSaved"}}"#;
    let doc = done_doc(outcome)
        .replacen(REQ, SESS, 1)
        .replace(r#""storeError":"none""#, r#""storeError":"permanent""#);
    let reply = decode_response(doc.as_bytes()).unwrap();
    let OperationStatus::Done(done) = judge_reply(sent, reply).into() else {
        panic!("{doc}");
    };
    let code = PairingStartFailure::NothingCanBeSaved;
    let failed = Outcome::PairingStartFailed(PairingStartFailed { code });
    assert_eq!(done.outcome, failed);
    assert_eq!(done.store_error, StoreErrorKind::Permanent);
}

fn minimal_doc(lifecycle: &str, persistence: &str, unsaved: &str) -> String {
    ok_doc(&t(&format!(
        r#"{{"snapshotMinimal":{{"lifecycle":{lifecycle},"emergency":{{"locked":true,"lockEpoch":4,"lockNumber":"1","persistence":{persistence}}},"unsaved":{unsaved},"adminChannel":{ADMIN_CHANNEL}}}}}"#
    )))
}

/// Each odd value decodes, with the lock state, in both kinds of snapshot. What can't be trusted
/// is unknown, never "none", "saved" or "not saved".
#[test]
fn no_odd_value_hides_the_lock_state() {
    let (lock, dev) = (
        r#""kind":"lock","deviceId":null"#,
        t(r#""deviceId":"<DEV>""#),
    );
    let counts = r#""notSaved":1,"unknown":0"#;
    let running = r#"{"kind":"lockSave","count":1}"#;
    let replaced = |from: &str, to: &str| {
        let unsaved = t(UNSAVED);
        assert!(unsaved.contains(from), "{from}");
        unsaved.replacen(from, to, 1)
    };
    let two = format!("{running},{running}");
    let details_start = UNSAVED.find(r#"{"counts""#).unwrap();
    let details_end = UNSAVED.find(r#","observed""#).unwrap();
    let cases: Vec<(String, Result<(), NoDetails>)> = vec![
        (t(UNSAVED), Ok(())),
        (
            replaced(&t(&UNSAVED[details_start..details_end]), "null"),
            Err(NoDetails::Unknown),
        ),
        // An unknown state is "unknown", but then the counts don't fit.
        (
            replaced(r#""state":"pending""#, r#""state":"new state!""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""state":"pending""#, r#""state":"saved""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""state":"pending""#, r#""state":"""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""kind":"lock""#, r#""kind":"newKind""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""kind":"lock""#, r#""kind":"revocation""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(&dev, r#""deviceId":"NOT-AN-ID""#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(&dev, r#""deviceId":null"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(lock, &format!(r#""kind":"lock",{dev}"#)),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""count":2"#, r#""count":3"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""count":2"#, r#""count":0"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""locks":1"#, r#""locks":9007199254740991"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(
                r#""locks":1,"revocations":1"#,
                r#""locks":2,"revocations":0"#,
            ),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""revocations":1"#, r#""revocations":9007199254740991"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(counts, r#""notSaved":0,"unknown":1"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""itemsOmitted":0"#, r#""itemsOmitted":1"#),
            Err(NoDetails::Inconsistent),
        ),
        (
            replaced(r#""itemsOmitted":0"#, r#""itemsOmitted":9007199254740991"#),
            Err(NoDetails::Inconsistent),
        ),
        (replaced(running, &two), Err(NoDetails::Inconsistent)),
        (
            replaced(running, r#"{"kind":"lockSave","count":0}"#),
            Err(NoDetails::Inconsistent),
        ),
        // These are unknown, but fit together.
        (
            replaced(running, r#"{"kind":"newKind","count":null}"#),
            Ok(()),
        ),
        (
            replaced(
                r#""oldestOperationMs":71000"#,
                r#""oldestOperationMs":null"#,
            ),
            Ok(()),
        ),
        (replaced(r#""operationsRunning""#, r#""newReason""#), Ok(())),
        (
            replaced(
                r#"{"oldestOperationMs":71000,"oldestReadMs":null,"exitBlockers":["operationsRunning","unsaved"],"stuckAfterMs":null}"#,
                "null",
            ),
            Ok(()),
        ),
    ];
    for (unsaved, expected) in &cases {
        for doc in [
            minimal_doc(r#""running""#, r#""pending""#, unsaved),
            ok_doc(&t(&format!(
                r#"{{"snapshot":{}}}"#,
                SNAPSHOT.replace(UNSAVED, unsaved)
            ))),
        ] {
            let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{e}: {doc}"));
            let (lock, view) = match &parsed.result {
                CommandResult::Ok(OkResult::SnapshotMinimal(s)) => (s.lock(), &s.unsaved),
                CommandResult::Ok(OkResult::Snapshot(s)) => (s.lock(), &s.unsaved),
                other => panic!("{other:?}"),
            };
            assert!(lock.locked);
            assert_eq!(view.details().map(drop), *expected, "{unsaved}");
        }
    }

    // An unknown item state is never read as another one.
    let doc = replaced(r#""state":"pending""#, r#""state":"notSavedYet""#)
        .replace(r#""pending":1"#, r#""pending":0"#)
        .replace(counts, r#""notSaved":1,"unknown":1"#);
    let doc = minimal_doc(r#""running""#, r#""notSavedYet""#, &doc);
    let parsed = decode_response(doc.as_bytes()).unwrap();
    let CommandResult::Ok(OkResult::SnapshotMinimal(s)) = parsed.result else {
        panic!()
    };
    let items = s.unsaved.details().unwrap().items();
    assert_eq!(items[0].state(), UnsavedState::Unknown);
    let unknown = LockPersistence::Known(SaveState::Unknown);
    assert_eq!(s.lock().persistence, unknown);

    // A lifecycle that isn't known, and everything is still there.
    for lifecycle in [r#""stopped""#, r#""forced-2""#, r#""Closed""#] {
        let doc = minimal_doc(lifecycle, "null", UNSAVED);
        let parsed = decode_response(doc.as_bytes()).unwrap();
        let CommandResult::Ok(OkResult::SnapshotMinimal(s)) = parsed.result else {
            panic!()
        };
        assert!(s.lock().locked && s.lifecycle.known().is_none());
        assert_eq!(s.shutdown_meaning(), ShutdownMeaning::Unclear);
    }
    // The structure stays strict: wrong types aren't odd values.
    for (from, to) in [
        (r#""state":"pending""#, r#""state":null"#),
        (r#""kind":"lock""#, r#""kind":5"#),
        (dev.as_str(), r#""deviceId":5"#),
        (r#""itemsOmitted":0"#, r#""itemsOmitted":null"#),
        (r#""itemsOmitted":0"#, r#""itemsOmitted":-1"#),
        (r#""count":2"#, r#""count":9007199254740992"#),
        (r#""revision":6"#, r#""revision":9007199254740992"#),
        (r#""revision":6"#, r#""revision":"6""#),
    ] {
        let doc = minimal_doc(r#""running""#, "null", &replaced(from, to));
        assert!(decode_response(doc.as_bytes()).is_err(), "{to}");
    }
}

/// Each lifecycle with nothing, something, contradictory and missing details. Nothing means
/// "saved" on its own, and only the five ends have an exit code.
#[test]
fn a_lifecycle_never_means_saved_on_its_own() {
    use SavingFailure::RecordsMayBeMissing;
    use ShutdownMeaning as M;
    let (none, some) = (unsaved_with("none", false), unsaved_with("none", true));
    let wrong = none.replace(r#""locks":0"#, r#""locks":1"#);
    let missing = r#"{"revision":6,"count":0,"savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"details":null,"observed":null}"#
        .to_owned();
    for &lifecycle in Lifecycle::ALL {
        // With nothing, something, contradictory and missing details. Something unsaved is
        // always 5 once the store has closed, as in the daemon.
        let closed = |nothing| [nothing, M::ClosedUnsaved, M::Unclear, M::Unclear];
        let expected = match lifecycle {
            Lifecycle::Running => [M::Running; 4],
            Lifecycle::Draining | Lifecycle::Closing => [M::InProgress; 4],
            Lifecycle::BlockedUnsaved => [M::Unclear, M::InProgress, M::Unclear, M::Unclear],
            Lifecycle::Closed => closed(M::ClosedClean),
            Lifecycle::ClosedProtectionBehind => closed(M::ClosedProtectionBehind),
            // The daemon says why. A copy without a reason is still 7, never cleaner.
            Lifecycle::ClosedSavingFailed => closed(M::ClosedSavingFailed(RecordsMayBeMissing)),
            // Also with nothing listed: then something is uncertain.
            Lifecycle::ClosedUnsaved => closed(M::ClosedUnsaved),
            Lifecycle::Forced => [M::Forced; 4],
            Lifecycle::Abandoned => [M::Abandoned; 4],
        };
        for kind in STATE_KINDS {
            let meaning = [&none, &some, &wrong, &missing].map(|unsaved| {
                let doc = state_doc(kind, lifecycle.as_str(), (false, "null"), unsaved);
                parse_state(&doc).meaning
            });
            // A count of 0 without details isn't "nothing unsaved".
            assert_eq!(meaning, expected, "{kind} {lifecycle:?}");

            // A saved lock: only a clean close if its rollback protection is up to date. Behind,
            // it is at best 6 (appendices A25 and A28). Everything else is the same as without a
            // lock.
            for (save, closed) in [
                ("saved", M::ClosedClean),
                ("savedRollbackProtectionBehind", M::ClosedProtectionBehind),
            ] {
                let persistence = format!(r#""{save}""#);
                let meaning = [&none, &some].map(|unsaved| {
                    let doc = state_doc(kind, lifecycle.as_str(), (true, &persistence), unsaved);
                    parse_state(&doc).meaning
                });
                let expected = match lifecycle {
                    Lifecycle::Closed => [closed, M::ClosedUnsaved],
                    _ => [expected[0], expected[1]],
                };
                assert_eq!(meaning, expected, "{kind} {lifecycle:?} {save}");
                let clean = lifecycle == Lifecycle::Closed && save == "saved";
                let code = meaning[0].daemon_exit_code();
                assert_eq!(code == Some(0), clean, "{kind} {lifecycle:?} {save}");
            }
        }
    }
    let codes = [
        (M::Running, None),
        (M::InProgress, None),
        (M::ShutdownFailed, None),
        (M::Unclear, None),
        (M::ClosedClean, Some(0)),
        (M::Forced, Some(3)),
        (M::ClosedUnsaved, Some(5)),
        (M::ClosedProtectionBehind, Some(6)),
        (
            M::ClosedSavingFailed(SavingFailure::RecordsMayBeMissing),
            Some(7),
        ),
        (
            M::ClosedSavingFailed(SavingFailure::AuditEntriesOnly),
            Some(7),
        ),
    ];
    for (meaning, code) in codes {
        assert_eq!(meaning.daemon_exit_code(), code, "{meaning:?}");
    }
}

/// `savingStopped` that is `true`, `null`, a value that this version doesn't know, or `false`
/// against the exit blocker `savingStopped`: no lifecycle reads as a clean close, or as one
/// whose protection is merely behind (appendix A27). Only `false` without that blocker can.
/// Something unsaved is still said, and the lock flag never changes.
#[test]
fn saving_that_may_have_stopped_is_never_a_clean_end() {
    use SavingFailure::RecordsMayBeMissing;
    use ShutdownMeaning as M;
    let (none, some) = (unsaved_with("none", false), unsaved_with("none", true));
    let flag = |unsaved: &str, value: &str| {
        let to = format!(r#""savingStopped":{value}"#);
        let changed = unsaved.replacen(r#""savingStopped":false"#, &to, 1);
        assert!(value == "false" || changed != unsaved);
        changed
    };
    let blocked = |unsaved: &str| {
        let to = r#""exitBlockers":["savingStopped"]"#;
        let changed = unsaved.replacen(r#""exitBlockers":[]"#, to, 1);
        assert_ne!(changed, unsaved);
        changed
    };
    let cases = [
        ("false", "false", false, SavingStopped::NotReported),
        ("true", "true", false, SavingStopped::Stopped),
        ("null", "null", false, SavingStopped::Unknown),
        (
            "an unknown value",
            r#""stoppedTwice""#,
            false,
            SavingStopped::Unknown,
        ),
        ("false, but blocked", "false", true, SavingStopped::Unknown),
    ];
    let mut clean = 0;
    for kind in STATE_KINDS {
        for (what, value, block, saving) in cases {
            let with = |unsaved: &str| match block {
                true => blocked(&flag(unsaved, value)),
                false => flag(unsaved, value),
            };
            let (none, some) = (with(&none), with(&some));
            for &lifecycle in Lifecycle::ALL {
                for lock in [(false, "null"), (true, r#""saved""#)] {
                    let doc = state_doc(kind, lifecycle.as_str(), lock, &none);
                    let state = parse_state(&doc);
                    assert_eq!(state.unsaved.saving_stopped(), saving, "{what}");
                    assert_eq!(state.lock.locked, lock.0, "{what}");
                    // Written out from the daemon's `ending`: stopped saving is 7, and a flag
                    // that can't be read can't tell 7 from 6 or 0.
                    let failed = M::ClosedSavingFailed(RecordsMayBeMissing);
                    let expected = match (lifecycle, saving) {
                        (Lifecycle::Closed, SavingStopped::NotReported) => M::ClosedClean,
                        (Lifecycle::ClosedProtectionBehind, SavingStopped::NotReported) => {
                            M::ClosedProtectionBehind
                        }
                        (Lifecycle::Closed | Lifecycle::ClosedProtectionBehind, s) => match s {
                            SavingStopped::Stopped => failed,
                            _ => M::Unclear,
                        },
                        (Lifecycle::ClosedSavingFailed, _) => failed,
                        (Lifecycle::ClosedUnsaved, _) => M::ClosedUnsaved,
                        (Lifecycle::BlockedUnsaved, _) => M::Unclear,
                        (Lifecycle::Running, _) => M::Running,
                        (Lifecycle::Draining | Lifecycle::Closing, _) => M::InProgress,
                        (Lifecycle::Forced, _) => M::Forced,
                        (Lifecycle::Abandoned, _) => M::Abandoned,
                    };
                    // A blocker next to a closed lifecycle is never a real end (appendix A29).
                    let expected = match block && CLOSED_LIFECYCLES.contains(&lifecycle) {
                        true => M::Unclear,
                        false => expected,
                    };
                    let why = format!("{kind} {what} {lifecycle:?} {lock:?}");
                    assert_eq!(state.meaning, expected, "{why}");
                    let code = state.meaning.daemon_exit_code();
                    if saving != SavingStopped::NotReported {
                        assert!(!matches!(code, Some(0 | 6)), "{why}");
                    }
                    assert_ne!(code, Some(4), "{why}");
                    clean += usize::from(state.meaning == M::ClosedClean);
                }
                // Something unsaved is said whatever the flag is.
                let doc = state_doc(kind, lifecycle.as_str(), (false, "null"), &some);
                if CLOSED_LIFECYCLES.contains(&lifecycle) {
                    let meaning = parse_state(&doc).meaning;
                    let expected = if block { M::Unclear } else { M::ClosedUnsaved };
                    assert_eq!(meaning, expected, "{kind} {what}");
                }
            }
        }
    }
    // Only with `false`: two locks in each of the three kinds of reply.
    assert_eq!(clean, 3 * 2);
}

/// `unsaved` with these values instead of `false` and 0.
fn with_values(unsaved: &str, saving: &str, c: &ShutdownConcerns, store_closed: bool) -> String {
    let from = r#""savingStopped":false,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"storeClosed":false,"shutdownFailed":false,"#;
    assert!(unsaved.contains(from), "{unsaved}");
    let m = &c.missed_rejections;
    let to = format!(
        r#""savingStopped":{saving},"uncertain":{},"protectionBehind":{},"missedRejections":{{"missing":{},"maybeMissing":{}}},"storeClosed":{store_closed},"shutdownFailed":{},"#,
        c.uncertain,
        c.protection_behind,
        m.missing(),
        m.maybe_missing(),
        c.shutdown_failed
    );
    unsaved.replacen(from, &to, 1)
}

// ---- the daemon's ends (appendix A28) -----------------------------------------------------------
//
// **A copy of the daemon's list. Update it together with the daemon.** `bridge-daemon` isn't a
// dependency of this crate, and mustn't become one, so these mirror `ShutdownPhase` in
// `crates/bridge-daemon/src/saves.rs` and `ending` and `exit_code` in its `main.rs`, as of
// appendix A28. If the daemon gains a phase, a flag or another order, change these first: the
// tests below then show what the protocol must decide.

/// The daemon's `ShutdownPhase`, variant for variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonPhase {
    Running,
    Draining,
    BlockedUnsaved,
    Closing,
    Closed,
    ClosedProtectionBehind,
    ClosedUnsaved,
    ClosedSavingFailed,
    Forced,
    Abandoned,
}

impl DaemonPhase {
    /// Every phase, in the daemon's order.
    const ALL: [Self; 10] = [
        Self::Running,
        Self::Draining,
        Self::BlockedUnsaved,
        Self::Closing,
        Self::Closed,
        Self::ClosedProtectionBehind,
        Self::ClosedUnsaved,
        Self::ClosedSavingFailed,
        Self::Forced,
        Self::Abandoned,
    ];

    /// What the daemon sends for it. No wildcard: a phase that is added doesn't compile until
    /// someone has decided.
    fn wire(self) -> Lifecycle {
        match self {
            Self::Running => Lifecycle::Running,
            Self::Draining => Lifecycle::Draining,
            Self::BlockedUnsaved => Lifecycle::BlockedUnsaved,
            Self::Closing => Lifecycle::Closing,
            Self::Closed => Lifecycle::Closed,
            Self::ClosedProtectionBehind => Lifecycle::ClosedProtectionBehind,
            Self::ClosedUnsaved => Lifecycle::ClosedUnsaved,
            Self::ClosedSavingFailed => Lifecycle::ClosedSavingFailed,
            Self::Forced => Lifecycle::Forced,
            Self::Abandoned => Lifecycle::Abandoned,
        }
    }

    /// The daemon's `ShutdownPhase::is_over`.
    fn is_over(self) -> bool {
        match self {
            Self::Closed
            | Self::ClosedProtectionBehind
            | Self::ClosedUnsaved
            | Self::ClosedSavingFailed
            | Self::Forced
            | Self::Abandoned => true,
            Self::Running | Self::Draining | Self::BlockedUnsaved | Self::Closing => false,
        }
    }
}

/// And back. No wildcard either: a lifecycle that is added doesn't compile until someone has
/// decided which phase sends it.
fn daemon_phase(lifecycle: Lifecycle) -> DaemonPhase {
    match lifecycle {
        Lifecycle::Running => DaemonPhase::Running,
        Lifecycle::Draining => DaemonPhase::Draining,
        Lifecycle::BlockedUnsaved => DaemonPhase::BlockedUnsaved,
        Lifecycle::Closing => DaemonPhase::Closing,
        Lifecycle::Closed => DaemonPhase::Closed,
        Lifecycle::ClosedProtectionBehind => DaemonPhase::ClosedProtectionBehind,
        Lifecycle::ClosedSavingFailed => DaemonPhase::ClosedSavingFailed,
        Lifecycle::ClosedUnsaved => DaemonPhase::ClosedUnsaved,
        Lifecycle::Forced => DaemonPhase::Forced,
        Lifecycle::Abandoned => DaemonPhase::Abandoned,
    }
}

/// The parts of the daemon's `ShutdownView` that its `ending` reads. `unsaved` is one
/// revocation that isn't saved, and `warning` a saved lock whose protection is behind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DaemonView {
    unsaved: bool,
    warning: bool,
    uncertain: bool,
    protection_behind: bool,
    saving_stopped: bool,
    missing: u64,
    maybe_missing: u64,
    shutdown_failed: bool,
}

impl DaemonView {
    /// Each of the eight values on or off.
    fn from_bits(bits: u8) -> Self {
        let on = |bit: u8| bits & (1 << bit) != 0;
        DaemonView {
            unsaved: on(0),
            warning: on(1),
            uncertain: on(2),
            protection_behind: on(3),
            saving_stopped: on(4),
            missing: on(5).into(),
            maybe_missing: on(6).into(),
            shutdown_failed: on(7),
        }
    }

    fn concerns(&self) -> ShutdownConcerns {
        ShutdownConcerns {
            uncertain: self.uncertain,
            protection_behind: self.protection_behind,
            missed_rejections: MissedRejections::new(self.missing, self.maybe_missing),
            shutdown_failed: self.shutdown_failed,
        }
    }

    /// What a server built from the same values sends, with the store closed or not.
    fn input(&self, store_closed: bool) -> UnsavedInput<'static> {
        let mut input = unsaved_input();
        input.store_closed = store_closed;
        input.lock.save = self
            .warning
            .then_some(SaveState::SavedRollbackProtectionBehind);
        input.revocations = match self.unsaved {
            true => vec![(DEV, UnsavedState::NotSaved)],
            false => Vec::new(),
        };
        input.running.clear();
        input.exit_blockers.clear();
        input.saving_stopped = self.saving_stopped;
        input.concerns = self.concerns();
        input
    }

    /// The same as text, with this `savingStopped`, in a reply of this kind.
    fn doc(&self, kind: &str, lifecycle: &str, saving: &str) -> String {
        let store_closed = lifecycle.starts_with("closed");
        self.doc_with(kind, lifecycle, saving, (store_closed, false))
    }

    /// The same, with `storeClosed` and whether an exit blocker is listed set as given.
    fn doc_with(&self, kind: &str, lifecycle: &str, saving: &str, state: (bool, bool)) -> String {
        let (store_closed, blocker) = state;
        let lock = match self.warning {
            true => (true, r#""savedRollbackProtectionBehind""#),
            false => (false, "null"),
        };
        let unsaved = unsaved_with("none", self.unsaved);
        let mut unsaved = with_values(&unsaved, saving, &self.concerns(), store_closed);
        if blocker {
            unsaved = unsaved.replacen(
                r#""exitBlockers":[]"#,
                r#""exitBlockers":["storeClosing"]"#,
                1,
            );
        }
        state_doc_raw(kind, lifecycle, lock, &unsaved)
    }
}

/// The daemon's `Ending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonEnding {
    Forced,
    Abandoned,
    Unsaved,
    SavingFailed,
    ProtectionBehind,
    Clean,
    NotOver,
}

/// The daemon's `ending`, line for line.
fn daemon_ending(phase: DaemonPhase, v: &DaemonView) -> DaemonEnding {
    use DaemonPhase::*;
    let failed = v.saving_stopped || v.missing > 0 || v.maybe_missing > 0;
    match phase {
        Forced => DaemonEnding::Forced,
        Abandoned => DaemonEnding::Abandoned,
        _ if v.unsaved => DaemonEnding::Unsaved,
        Closed | ClosedProtectionBehind | ClosedSavingFailed | ClosedUnsaved
            if v.uncertain || v.shutdown_failed =>
        {
            DaemonEnding::Unsaved
        }
        ClosedUnsaved => DaemonEnding::Unsaved,
        ClosedSavingFailed => DaemonEnding::SavingFailed,
        Closed | ClosedProtectionBehind if failed => DaemonEnding::SavingFailed,
        ClosedProtectionBehind => DaemonEnding::ProtectionBehind,
        Closed if v.protection_behind || v.warning => DaemonEnding::ProtectionBehind,
        Closed => DaemonEnding::Clean,
        Running | Draining | BlockedUnsaved | Closing => DaemonEnding::NotOver,
    }
}

/// The daemon's `exit_code` (`FAILED` is 1).
fn daemon_exit_code(ending: DaemonEnding) -> u8 {
    match ending {
        DaemonEnding::Forced => 3,
        DaemonEnding::Unsaved | DaemonEnding::Abandoned => 5,
        DaemonEnding::SavingFailed => 7,
        DaemonEnding::ProtectionBehind => 6,
        DaemonEnding::Clean => 0,
        DaemonEnding::NotOver => 1,
    }
}

/// The daemon's `only_audit_entries_missing`: the shorter text for code 7.
fn daemon_audit_only(phase: DaemonPhase, v: &DaemonView) -> bool {
    daemon_ending(phase, v) == DaemonEnding::SavingFailed
        && !v.saving_stopped
        && (v.missing > 0 || v.maybe_missing > 0)
}

/// What the protocol must say for a state of the daemon that it can read in full. Before the
/// end, the daemon doesn't exit, so there is no code.
fn expected_meaning(phase: DaemonPhase, v: &DaemonView) -> Option<(ShutdownMeaning, u8)> {
    use ShutdownMeaning as M;
    if !phase.is_over() {
        return None;
    }
    let ending = daemon_ending(phase, v);
    let meaning = match ending {
        DaemonEnding::Forced => M::Forced,
        DaemonEnding::Abandoned => M::Abandoned,
        DaemonEnding::Unsaved => M::ClosedUnsaved,
        DaemonEnding::SavingFailed if daemon_audit_only(phase, v) => {
            M::ClosedSavingFailed(SavingFailure::AuditEntriesOnly)
        }
        DaemonEnding::SavingFailed => M::ClosedSavingFailed(SavingFailure::RecordsMayBeMissing),
        DaemonEnding::ProtectionBehind => M::ClosedProtectionBehind,
        DaemonEnding::Clean => M::ClosedClean,
        DaemonEnding::NotOver => unreachable!("{phase:?} is over"),
    };
    Some((meaning, daemon_exit_code(ending)))
}

/// One state of the daemon for each phase that it can really have there, what the server sends
/// for it, what that means and the daemon's exit code. Decided for each phase, with no wildcard.
type Row = (DaemonView, &'static str, ShutdownMeaning, Option<u8>);

fn decided(phase: DaemonPhase) -> Vec<Row> {
    use DaemonPhase as P;
    use SavingFailure::{AuditEntriesOnly, RecordsMayBeMissing};
    use ShutdownMeaning as M;
    let nothing = DaemonView::default();
    let unsaved = DaemonView {
        unsaved: true,
        ..nothing
    };
    let stopped = DaemonView {
        saving_stopped: true,
        ..nothing
    };
    match phase {
        P::Running => vec![(nothing, "running", M::Running, None)],
        P::Draining => vec![
            (unsaved, "draining", M::InProgress, None),
            (
                DaemonView {
                    shutdown_failed: true,
                    ..unsaved
                },
                "draining",
                M::ShutdownFailed,
                None,
            ),
        ],
        P::BlockedUnsaved => vec![(unsaved, "blockedUnsaved", M::InProgress, None)],
        P::Closing => vec![
            (nothing, "closing", M::InProgress, None),
            (
                DaemonView {
                    shutdown_failed: true,
                    ..nothing
                },
                "closing",
                M::ShutdownFailed,
                None,
            ),
        ],
        P::Closed => vec![(nothing, "closed", M::ClosedClean, Some(0))],
        P::ClosedProtectionBehind => vec![
            (
                DaemonView {
                    protection_behind: true,
                    ..nothing
                },
                "closedProtectionBehind",
                M::ClosedProtectionBehind,
                Some(6),
            ),
            (
                DaemonView {
                    warning: true,
                    protection_behind: true,
                    ..nothing
                },
                "closedProtectionBehind",
                M::ClosedProtectionBehind,
                Some(6),
            ),
        ],
        P::ClosedSavingFailed => vec![
            (
                stopped,
                "closedSavingFailed",
                M::ClosedSavingFailed(RecordsMayBeMissing),
                Some(7),
            ),
            (
                DaemonView {
                    missing: 2,
                    ..stopped
                },
                "closedSavingFailed",
                M::ClosedSavingFailed(RecordsMayBeMissing),
                Some(7),
            ),
            (
                DaemonView {
                    missing: 1,
                    ..nothing
                },
                "closedSavingFailed",
                M::ClosedSavingFailed(AuditEntriesOnly),
                Some(7),
            ),
            (
                DaemonView {
                    maybe_missing: 1,
                    protection_behind: true,
                    ..nothing
                },
                "closedSavingFailed",
                M::ClosedSavingFailed(AuditEntriesOnly),
                Some(7),
            ),
        ],
        P::ClosedUnsaved => vec![
            (unsaved, "closedUnsaved", M::ClosedUnsaved, Some(5)),
            // Nothing listed, but a result is uncertain.
            (
                DaemonView {
                    uncertain: true,
                    ..nothing
                },
                "closedUnsaved",
                M::ClosedUnsaved,
                Some(5),
            ),
            (
                DaemonView {
                    uncertain: true,
                    saving_stopped: true,
                    ..nothing
                },
                "closedUnsaved",
                M::ClosedUnsaved,
                Some(5),
            ),
        ],
        P::Forced => vec![(unsaved, "forced", M::Forced, Some(3))],
        // Nothing listed as unsaved (the daemon refuses otherwise), but never better than 5,
        // whatever else is on.
        P::Abandoned => vec![
            (nothing, "abandoned", M::Abandoned, Some(5)),
            (stopped, "abandoned", M::Abandoned, Some(5)),
        ],
    }
}

/// Each phase of the daemon with its wire value, its meaning and its exit code. Every phase and
/// every lifecycle is decided exactly once, and the codes are exactly 0, 3, 5, 6 and 7.
#[test]
fn each_daemon_phase_has_one_wire_value_meaning_and_code() {
    // One lifecycle for each phase and back, and none left over on either side.
    assert_eq!(
        DaemonPhase::ALL.len(),
        Lifecycle::ALL.len(),
        "a phase is missing"
    );
    for &lifecycle in Lifecycle::ALL {
        let phase = daemon_phase(lifecycle);
        assert_eq!(phase.wire(), lifecycle, "{phase:?}");
        assert!(
            DaemonPhase::ALL.contains(&phase),
            "{lifecycle:?} has no row"
        );
    }
    let mut codes = std::collections::BTreeSet::new();
    for phase in DaemonPhase::ALL {
        assert_eq!(daemon_phase(phase.wire()), phase);
        let rows = decided(phase);
        assert!(!rows.is_empty(), "{phase:?}");
        for (view, wire, meaning, code) in rows {
            let why = format!("{phase:?} {view:?}");
            assert_eq!(phase.wire().as_str(), wire, "{why}");
            // The daemon agrees.
            let daemon = expected_meaning(phase, &view);
            assert_eq!(daemon, code.map(|code| (meaning, code)), "{why}");
            // What a server sends for it, and what a client reads, in every state reply.
            let input = view.input(CLOSED_LIFECYCLES.contains(&phase.wire()));
            let mut snapshot = snapshot_input();
            (snapshot.lifecycle, snapshot.unsaved) = (phase.wire(), input.clone());
            let mut minimal = snapshot_input();
            (minimal.lifecycle, minimal.unsaved) = (phase.wire(), input.clone());
            minimal.mode = Mode::Unrecognized;
            for result in [
                OkResult::shutdown(phase.wire(), &input),
                OkResult::snapshot(&snapshot),
                OkResult::snapshot(&minimal),
            ] {
                let frame = encode_response(&response(CommandResult::Ok(result))).unwrap();
                let text = std::str::from_utf8(frame.as_bytes()).unwrap();
                assert!(text.contains(&format!(r#""lifecycle":"{wire}""#)), "{why}");
                let state = parse_state(text);
                assert_eq!(state.meaning, meaning, "{why}");
                assert_eq!(state.meaning.daemon_exit_code(), code, "{why}");
            }
            codes.extend(code);
        }
    }
    assert_eq!(codes.into_iter().collect::<Vec<_>>(), [0, 3, 5, 6, 7]);
}

/// Every phase with every combination of the eight values that the daemon's `ending` reads, also
/// the ones that it can't have. Where the client can read all of them, its code is the daemon's,
/// and so is the text that code 7 needs. A `savingStopped` that it can't read only gives a code
/// if the daemon's would be the same either way. Before the end, there is none.
#[test]
fn exit_codes_follow_the_daemons_ending_in_every_combination() {
    use ShutdownMeaning as M;
    let mut seen = std::collections::BTreeMap::new();
    for phase in DaemonPhase::ALL {
        for bits in 0..=u8::MAX {
            let view = DaemonView::from_bits(bits);
            let lifecycle = phase.wire().as_str();
            let why = format!("{phase:?} {view:?}");
            let read = |saving: &str| parse_state(&view.doc("shutdown", lifecycle, saving));
            let state = read(if view.saving_stopped { "true" } else { "false" });
            let meaning = state.meaning;
            let code = meaning.daemon_exit_code();
            match expected_meaning(phase, &view) {
                Some((expected, daemon)) => {
                    assert_eq!(meaning, expected, "{why}");
                    assert_eq!(code, Some(daemon), "{why}");
                    *seen.entry(daemon).or_insert(0) += 1;
                }
                None => {
                    let before_the_end = [M::Running, M::InProgress, M::ShutdownFailed, M::Unclear];
                    assert!(before_the_end.contains(&meaning), "{why}: {meaning:?}");
                    assert_eq!(code, None, "{why}");
                }
            }
            // The same with a flag that can't be read.
            let other = DaemonView {
                saving_stopped: !view.saving_stopped,
                ..view
            };
            let both = [&view, &other].map(|v| expected_meaning(phase, v).map(|(_, code)| code));
            for saving in ["null", r#""unknown""#] {
                let unread = read(saving);
                assert_eq!(unread.unsaved.saving_stopped(), SavingStopped::Unknown);
                let code = unread.meaning.daemon_exit_code();
                match code {
                    Some(code) => assert_eq!(both, [Some(code); 2], "{why} {saving}"),
                    None => assert!(both[0] != both[1] || both[0].is_none(), "{why} {saving}"),
                }
                // It never claims that saving never stopped.
                let audit_only = M::ClosedSavingFailed(SavingFailure::AuditEntriesOnly);
                assert_ne!(unread.meaning, audit_only, "{why} {saving}");
            }
        }
    }
    // Each of the daemon's codes, and nothing else.
    assert_eq!(seen.keys().copied().collect::<Vec<_>>(), [0, 3, 5, 6, 7]);
    assert_eq!(seen[&0], 1, "only one combination is clean");
}

/// `closed` is the clean end only with nothing else. Each value alone makes it the daemon's code
/// for that value, never 0, in every state reply.
#[test]
fn closed_is_clean_only_with_nothing_else() {
    use SavingFailure::{AuditEntriesOnly, RecordsMayBeMissing};
    use ShutdownMeaning as M;
    let nothing = DaemonView::default();
    let cases = [
        ("nothing", nothing, M::ClosedClean),
        (
            "protection behind",
            DaemonView {
                protection_behind: true,
                ..nothing
            },
            M::ClosedProtectionBehind,
        ),
        (
            "a lock whose protection is behind",
            DaemonView {
                warning: true,
                ..nothing
            },
            M::ClosedProtectionBehind,
        ),
        (
            "saving stopped",
            DaemonView {
                saving_stopped: true,
                ..nothing
            },
            M::ClosedSavingFailed(RecordsMayBeMissing),
        ),
        (
            "an audit entry missing",
            DaemonView {
                missing: 1,
                ..nothing
            },
            M::ClosedSavingFailed(AuditEntriesOnly),
        ),
        (
            "an audit entry maybe missing",
            DaemonView {
                maybe_missing: 1,
                ..nothing
            },
            M::ClosedSavingFailed(AuditEntriesOnly),
        ),
        (
            "uncertain",
            DaemonView {
                uncertain: true,
                ..nothing
            },
            M::ClosedUnsaved,
        ),
        (
            "shutdown failed",
            DaemonView {
                shutdown_failed: true,
                ..nothing
            },
            M::ClosedUnsaved,
        ),
        (
            "unsaved",
            DaemonView {
                unsaved: true,
                ..nothing
            },
            M::ClosedUnsaved,
        ),
    ];
    for kind in STATE_KINDS {
        for (what, view, expected) in cases {
            let saving = if view.saving_stopped { "true" } else { "false" };
            let state = parse_state(&view.doc(kind, "closed", saving));
            assert_eq!(state.meaning, expected, "{kind}: {what}");
            let code = state.meaning.daemon_exit_code();
            assert_eq!(code == Some(0), what == "nothing", "{kind}: {what}");
            let daemon = daemon_exit_code(daemon_ending(DaemonPhase::Closed, &view));
            assert_eq!(code, Some(daemon), "{kind}: {what}");
        }
    }
}

/// A closed lifecycle with a store that isn't closed, or with something that still blocks the
/// exit, is `Unclear` (appendix A29, 4.1): a wrong server must not look like "all saved". The same
/// states with a closed store and no blocker are read as before.
#[test]
fn a_closed_lifecycle_needs_a_closed_store_and_no_blocker() {
    let lock = (false, "null");
    let nothing = unsaved_with("none", false);
    let unsaved = unsaved_with("none", true);
    let blocked = |text: &str| nothing.replacen(r#""exitBlockers":[]"#, text, 1);
    for kind in STATE_KINDS {
        for lifecycle in CLOSED_LIFECYCLES {
            let name = lifecycle.as_str();
            let why = format!("{kind} {name}");
            // With the store closed and no blocker, it is a real end.
            let end = parse_state(&state_doc(kind, name, lock, &nothing)).meaning;
            assert_ne!(end, ShutdownMeaning::Unclear, "{why}");
            assert!(end.daemon_exit_code().is_some(), "{why}");
            // The store isn't closed, whatever else the state says.
            for (what, text) in [("nothing", &nothing), ("unsaved", &unsaved)] {
                let doc = state_doc_raw(kind, name, lock, text);
                assert!(doc.contains(r#""storeClosed":false"#), "{why} {what}");
                let state = parse_state(&doc);
                assert_eq!(state.meaning, ShutdownMeaning::Unclear, "{why} {what}");
                assert_eq!(state.meaning.daemon_exit_code(), None, "{why} {what}");
            }
            // A blocker, also one that this version doesn't know, with a closed store.
            for blockers in [
                r#""exitBlockers":["storeClosing"]"#,
                r#""exitBlockers":["operationsRunning","unsaved"]"#,
                r#""exitBlockers":["unsaved"]"#,
                r#""exitBlockers":["somethingNew"]"#,
            ] {
                let doc = state_doc(kind, name, lock, &blocked(blockers));
                assert!(doc.contains(r#""storeClosed":true"#), "{why} {blockers}");
                let state = parse_state(&doc);
                assert_eq!(state.meaning, ShutdownMeaning::Unclear, "{why} {blockers}");
                assert_eq!(state.meaning.daemon_exit_code(), None, "{why} {blockers}");
            }
        }
    }
}

/// The server never sends a closed lifecycle for a store that isn't closed. It is still closing.
#[test]
fn a_server_sends_no_closed_lifecycle_without_a_closed_store() {
    for lifecycle in CLOSED_LIFECYCLES {
        for bits in 0..=u8::MAX {
            let view = DaemonView::from_bits(bits);
            let open = view.input(false);
            let result = OkResult::shutdown(lifecycle, &open);
            let OkResult::Shutdown(sent) = &result else {
                panic!("{result:?}");
            };
            let sent = sent.lifecycle.known().unwrap();
            assert_eq!(sent, Lifecycle::Closing, "{lifecycle:?} {view:?}");
            let frame = encode_response(&response(CommandResult::Ok(result))).unwrap();
            let state = parse_state(std::str::from_utf8(frame.as_bytes()).unwrap());
            let expected = match view.shutdown_failed {
                true => ShutdownMeaning::ShutdownFailed,
                false => ShutdownMeaning::InProgress,
            };
            assert_eq!(state.meaning, expected, "{lifecycle:?} {view:?}");
            assert_eq!(state.meaning.daemon_exit_code(), None, "{view:?}");
        }
    }
}

/// Code 7 has two meanings, like the daemon's two texts. Only audit entries missing or maybe
/// missing, with saving never stopped, is `AuditEntriesOnly`. Saving stopped, alone or with
/// missing entries, or a flag that can't be read, is `RecordsMayBeMissing`.
#[test]
fn code_7_tells_missing_audit_entries_apart_from_stopped_saving() {
    use SavingFailure::{AuditEntriesOnly, RecordsMayBeMissing};
    for lifecycle in ["closed", "closedProtectionBehind", "closedSavingFailed"] {
        for (saving, missing, maybe, expected) in [
            ("false", 1, 0, AuditEntriesOnly),
            ("false", 0, 1, AuditEntriesOnly),
            ("false", 2, 3, AuditEntriesOnly),
            ("true", 0, 0, RecordsMayBeMissing),
            ("true", 1, 0, RecordsMayBeMissing),
            ("true", 0, 1, RecordsMayBeMissing),
            ("null", 1, 0, RecordsMayBeMissing),
            (r#""unknown""#, 0, 1, RecordsMayBeMissing),
        ] {
            let view = DaemonView {
                missing,
                maybe_missing: maybe,
                ..DaemonView::default()
            };
            for kind in STATE_KINDS {
                let state = parse_state(&view.doc(kind, lifecycle, saving));
                let case = format!("{kind} {lifecycle} {saving} {missing} {maybe}");
                let meaning = ShutdownMeaning::ClosedSavingFailed(expected);
                assert_eq!(state.meaning, meaning, "{case}");
                assert_eq!(state.meaning.daemon_exit_code(), Some(7), "{case}");
                let missed = state.unsaved.missed_rejections();
                assert_eq!((missed.missing(), missed.maybe_missing()), (missing, maybe));
            }
        }
    }
}

/// `storeStuck` and `lateChange` are retired. This version can't send them, and receives them
/// like any unknown value: the lifecycle is unclear, with no exit code, and the blocker is
/// "another reason". Exit code 4 is never given, for any state.
#[test]
fn retired_values_are_unknown_and_never_give_code_4() {
    assert!(!Lifecycle::ALL.iter().any(|l| l.as_str() == "storeStuck"));
    assert!(!ExitBlocker::ALL.iter().any(|b| b.as_str() == "lateChange"));
    // A server that has the old name stored can't send it as a known one.
    let stored: Label<Lifecycle> = Label::from_stored("storeStuck");
    assert_eq!(stored.known(), None);
    let (none, some) = (unsaved_with("none", false), unsaved_with("none", true));
    for kind in STATE_KINDS {
        for unsaved in [&none, &some] {
            for lock in [(false, "null"), (true, r#""saved""#)] {
                let doc = state_doc(kind, "storeStuck", lock, unsaved);
                let state = parse_state(&doc);
                assert_eq!(state.meaning.daemon_exit_code(), None, "{doc}");
                assert_eq!(state.meaning, ShutdownMeaning::Unclear, "{doc}");
                assert_eq!(state.lock.locked, lock.0, "{doc}");
            }
        }
    }
    // No state of the matrix gives 4 either.
    for phase in DaemonPhase::ALL {
        for bits in 0..=u8::MAX {
            let view = DaemonView::from_bits(bits);
            for saving in ["true", "false", "null"] {
                let doc = view.doc("snapshotMinimal", phase.wire().as_str(), saving);
                let code = parse_state(&doc).meaning.daemon_exit_code();
                assert_ne!(code, Some(4), "{phase:?} {view:?} {saving}");
            }
        }
    }
}

/// A reason that this version doesn't know, also a retired one, is never left out: it is "another
/// reason" (`None`), in its place among the others.
#[test]
fn an_unknown_exit_blocker_is_never_left_out() {
    let unsaved = unsaved_with("none", true);
    for (blockers, expected) in [
        (r#"["lateChange"]"#, vec![None]),
        (
            r#"["lateChange","unsaved"]"#,
            vec![None, Some(ExitBlocker::Unsaved)],
        ),
        (
            r#"["shutdownFailed","somethingNew","storeClosing"]"#,
            vec![
                Some(ExitBlocker::ShutdownFailed),
                None,
                Some(ExitBlocker::StoreClosing),
            ],
        ),
        (r#"["storeStuck"]"#, vec![None]),
    ] {
        let doc = unsaved.replacen(
            r#""exitBlockers":[]"#,
            &format!(r#""exitBlockers":{blockers}"#),
            1,
        );
        assert_ne!(doc, unsaved);
        for kind in STATE_KINDS {
            let state = parse_state(&state_doc(kind, "closing", (false, "null"), &doc));
            let observed = state.unsaved.observed().unwrap();
            let got: Vec<_> = observed.exit_blockers().collect();
            assert_eq!(got, expected, "{kind} {blockers}");
            // It changes nothing else.
            assert_eq!(state.meaning, ShutdownMeaning::InProgress, "{blockers}");
        }
    }
    // The server sends the new ones by name.
    let mut input = unsaved_input();
    input.exit_blockers = vec![ExitBlocker::StoreClosing, ExitBlocker::ShutdownFailed];
    let view = unsaved_over_the_wire(&input);
    let text = serde_json::to_string(&view).unwrap();
    assert!(
        text.contains(r#""exitBlockers":["shutdownFailed","storeClosing"]"#),
        "{text}"
    );
}

/// The new values are strict: each must be there once, with its own type, and is sent as it is.
/// A server never sends a closed lifecycle that is cleaner than the rest of its state.
#[test]
fn the_values_outside_the_revision_are_strict_and_sent_as_they_are() {
    let unsaved = unsaved_with("none", true);
    let doc = state_doc("shutdown", "draining", (false, "null"), &unsaved);
    assert!(decode_response(doc.as_bytes()).is_ok());
    for (from, to) in [
        (r#""uncertain":false,"#, ""),
        (r#""uncertain":false"#, r#""uncertain":null"#),
        (r#""uncertain":false"#, r#""uncertain":0"#),
        (r#""protectionBehind":false,"#, ""),
        (
            r#""protectionBehind":false"#,
            r#""protectionBehind":"false""#,
        ),
        (r#""storeClosed":false,"#, ""),
        (r#""storeClosed":false"#, r#""storeClosed":null"#),
        (r#""shutdownFailed":false,"#, ""),
        (r#""shutdownFailed":false"#, r#""shutdownFailed":1"#),
        (r#""missedRejections":{"missing":0,"maybeMissing":0},"#, ""),
        (
            r#""missedRejections":{"missing":0,"#,
            r#""missedRejections":null,"x":{"missing":0,"#,
        ),
        (r#""missing":0"#, r#""missing":null"#),
        (r#""missing":0"#, r#""missing":-1"#),
        (r#""missing":0"#, r#""missing":9007199254740992"#),
        (r#""maybeMissing":0"#, r#""maybeMissing":0.5"#),
        (
            r#""maybeMissing":0}"#,
            r#""maybeMissing":0,"maybeMissing":0}"#,
        ),
        (r#""maybeMissing":0}"#, r#""maybeMissing":0,"other":0}"#),
        (
            r#""uncertain":false,"#,
            r#""uncertain":false,"uncertain":false,"#,
        ),
    ] {
        assert!(doc.contains(from), "{from}");
        let broken = doc.replacen(from, to, 1);
        let parsed = decode_response(broken.as_bytes());
        assert_eq!(parsed.err(), Some(ProtoError::Schema), "{to}");
    }
    let max = doc.replacen(r#""missing":0"#, r#""missing":9007199254740991"#, 1);
    let state = parse_state(&max);
    assert_eq!(
        state.unsaved.missed_rejections().missing(),
        MAX_SAFE_INTEGER
    );

    // Each value is sent as it is, and numbers that can't be sent stop at the largest one.
    let mut input = unsaved_input();
    input.concerns = ShutdownConcerns {
        uncertain: true,
        protection_behind: false,
        missed_rejections: MissedRejections::new(u64::MAX, 7),
        shutdown_failed: true,
    };
    input.store_closed = true;
    let view = unsaved_over_the_wire(&input);
    assert_eq!(view.concerns(), input.concerns);
    assert!(view.uncertain() && !view.protection_behind() && view.shutdown_failed());
    assert!(view.store_closed());
    let missed = view.missed_rejections();
    assert_eq!(
        (missed.missing(), missed.maybe_missing()),
        (MAX_SAFE_INTEGER, 7)
    );

    // A closed lifecycle is never sent cleaner than the state, in the daemon's order. Every
    // other lifecycle is sent as it is.
    let closed = [
        Lifecycle::Closed,
        Lifecycle::ClosedProtectionBehind,
        Lifecycle::ClosedSavingFailed,
        Lifecycle::ClosedUnsaved,
    ];
    for &lifecycle in Lifecycle::ALL {
        for bits in 0..=u8::MAX {
            let view = DaemonView::from_bits(bits);
            let sent = match OkResult::shutdown(lifecycle, &view.input(true)) {
                OkResult::Shutdown(s) => s.lifecycle.known().unwrap(),
                other => panic!("{other:?}"),
            };
            let Some(given) = closed.iter().position(|l| *l == lifecycle) else {
                assert_eq!(sent, lifecycle, "{view:?}");
                continue;
            };
            // What the daemon would end with for these values, if it had sent `closed`.
            let needed = match daemon_ending(DaemonPhase::Closed, &view) {
                DaemonEnding::Clean => 0,
                DaemonEnding::ProtectionBehind => 1,
                DaemonEnding::SavingFailed => 2,
                DaemonEnding::Unsaved => 3,
                other => panic!("{other:?}"),
            };
            assert_eq!(sent, closed[given.max(needed)], "{lifecycle:?} {view:?}");
        }
    }
}

/// The longest values in every field, with 50 items, all kinds and all blockers. The full
/// snapshot also fits the buffer for secrets, so it never has to fall back because of them.
#[test]
fn the_largest_states_fit_their_limits() {
    let ids: Vec<String> = (0..1000).map(sendable_id).collect();
    let max = MAX_SAFE_INTEGER;
    let mut unsaved = unsaved_input();
    unsaved.revision = max;
    unsaved.saving_stopped = true;
    unsaved.lock = LockInput {
        epoch: max,
        number: max,
        save: Some(SaveState::NotSaved),
    };
    unsaved.oldest_read = Some(std::time::Duration::from_millis(max));
    let revocations = ids.iter().map(|id| (id.as_str(), UnsavedState::NotSaved));
    unsaved.revocations = revocations.collect();
    let kinds = OperationKind::ALL.iter();
    unsaved.running = kinds.map(|kind| (*kind, max as usize)).collect();
    unsaved.exit_blockers = ExitBlocker::ALL.to_vec();
    unsaved.oldest_operation = Some(std::time::Duration::from_millis(max));
    unsaved.concerns = ShutdownConcerns {
        uncertain: true,
        protection_behind: true,
        missed_rejections: MissedRejections::new(u64::MAX, u64::MAX),
        shutdown_failed: true,
    };
    unsaved.store_closed = false;
    let name = "\"".repeat(256);
    let mut input = snapshot_input();
    input.lifecycle = Lifecycle::BlockedUnsaved;
    input.server_name = &name;
    input.unsaved = unsaved.clone();
    let mut pairing = pairing_input(PairingPhase::Pending, Some(SAS_MARK));
    pairing.request.as_mut().unwrap().device_name = &name;
    input.pairing = Some(pairing);
    let full = OkResult::snapshot(&input);
    assert!(matches!(full, OkResult::Snapshot(_)));
    let full = encode_response(&response(CommandResult::Ok(full))).unwrap();
    input.mode = Mode::Unrecognized;
    let minimal = OkResult::snapshot(&input);
    assert!(matches!(minimal, OkResult::SnapshotMinimal(_)));
    let minimal = encode_response(&response(CommandResult::Ok(minimal))).unwrap();

    let seq = SafeU64::new(max).unwrap();
    let state = ForceState {
        seq,
        phase: ForcePhase::ShuttingDown,
        unsaved: UnsavedInput {
            revision: max - 1,
            ..unsaved
        },
    };
    let cmd = format!(
        r#"{{"shutdownForce":{{"unsavedRevision":{},"uncertain":true,"protectionBehind":true,"missedRejections":{{"missing":{max},"maybeMissing":{max}}},"shutdownFailed":true}}}}"#,
        max - 1
    );
    let request = parse_request(&cmd);
    let sent = SentRequest::of(&request);
    let prepared = ForceReply::prepare(sent, request.instance_id, &state).unwrap();
    let forced = prepared.unwrap().commit(&Forces(&state)).unwrap();
    let force_request = encode_request(&request).unwrap();

    let sizes = [&full, &minimal, &forced, &force_request].map(|frame| {
        let text = std::str::from_utf8(frame.as_bytes()).unwrap();
        (frame.len(), depth(text))
    });
    eprintln!("NUMBERS largest snapshot, minimal, shutdownForced, shutdownForce: {sizes:?}");
    assert!(full.len() < 16 * 1024, "{sizes:?}");
    assert!(
        minimal.len() < 16 * 1024 && forced.len() < 2048,
        "{sizes:?}"
    );
    // It has grown by what the revision doesn't cover (appendix A28).
    assert!(force_request.len() < 384, "{sizes:?}");
    assert!(sizes.iter().all(|(_, depth)| *depth <= 8), "{sizes:?}");
    assert!(decode_response(forced.as_bytes()).is_ok());
}

// ---- forced shutdown (appendices A14 and A15) --------------------------------------------------

/// Checks a state that never changes, for the size of the reply. How a real daemon checks and
/// commits is tested in `typed_tests.rs`.
struct Forces<'a>(&'a ForceState<'a>);

impl ForceGate for Forces<'_> {
    type Permit<'g>
        = Forced
    where
        Self: 'g;

    fn check(&self, expected: &ForceExpectation) -> Result<Forced, ForceRefusal> {
        let unsaved = &self.0.unsaved;
        expected.check(ForceNow {
            phase: self.0.phase,
            revision: unsaved.revision,
            saving_stopped: unsaved.saving_stopped,
            concerns: unsaved.concerns,
            lock: unsaved.lock,
            // In the order in which they were read: the check doesn't depend on it.
            revocations: unsaved.revocations.iter().copied(),
            running: unsaved.running.iter().copied(),
        })?;
        Ok(Forced)
    }
}

struct Forced;

impl ForcePermit for Forced {
    fn commit(self, record: ForceRecord) {
        assert!(format!("{record:?}").contains("abandoned"));
    }
}

/// The phase is checked first, then whether anything is unsaved, then the revision: the same
/// order as in the daemon.
#[test]
fn each_phase_allows_exactly_its_own_force_results() {
    let request = parse_request(
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
    );
    let seq = SafeU64::new(42).unwrap();
    for phase in [
        ForcePhase::Running,
        ForcePhase::ShuttingDown,
        ForcePhase::Over,
    ] {
        for (unsaved, revision) in [(true, 6), (true, 5), (true, 7), (false, 6), (false, 7)] {
            for saving_stopped in [false, true] {
                let mut state = ForceState {
                    seq,
                    phase,
                    unsaved: unsaved_input(),
                };
                state.unsaved.revision = revision;
                state.unsaved.saving_stopped = saving_stopped;
                if !unsaved {
                    state.unsaved.lock.save = None;
                    state.unsaved.revocations.clear();
                }
                let expected = match (phase, unsaved, revision) {
                    (ForcePhase::Running, ..) => Some(ForceRefusal::NotShuttingDown),
                    (ForcePhase::Over, ..) => Some(ForceRefusal::ShutdownFinished),
                    (ForcePhase::ShuttingDown, false, _) => Some(ForceRefusal::NothingUnsaved),
                    (ForcePhase::ShuttingDown, true, 6) => None,
                    (ForcePhase::ShuttingDown, true, _) => Some(ForceRefusal::UnsavedChanged),
                };
                let prepared =
                    ForceReply::prepare(SentRequest::of(&request), request.instance_id, &state);
                let refusal = prepared.unwrap().err();
                assert_eq!(refusal, expected, "{phase:?} {unsaved} {revision}");
            }
        }
    }
}

/// `shutdownForce` is a strict command after Hello, and nothing else. No other command or frame
/// takes its arguments.
#[test]
fn a_forced_shutdown_has_exactly_one_form() {
    let body = r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#;
    let Command::ShutdownForce(force) = parse_request(body).cmd else {
        panic!()
    };
    assert_eq!(force.unsaved_revision().get(), 6);

    // Never a first frame: alone, as a request, with the magic and IDs, or inside another frame.
    let magic = t(r#""magic":"agettalk-admin","requestId":"<REQ>","instanceId":"<INST>""#);
    let mut frozen = vec![
        body.to_owned(),
        req_doc(body),
        format!(r#"{{"shutdownForce":{{{magic}}}}}"#),
        format!(r#"{{"shutdownForce":{{{magic},"unsavedRevision":6}}}}"#),
        format!(r#"{{"cmd":{body}}}"#),
        t(r#"{"stopForcefully":{"magic":"agettalk-admin","requestId":"<REQ>"}}"#),
    ];
    for extra in [
        r#""force":true"#,
        r#""unsavedRevision":6"#,
        r#""shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}"#,
    ] {
        frozen.push(format!(r#"{{"stopGracefully":{{{magic},{extra}}}}}"#));
    }
    for (name, doc) in FIRST_FRAMES {
        let inner = &doc[1..doc.len() - 1];
        let force = &body[1..body.len() - 1];
        frozen.push(format!("{{{inner},{force}}}"));
        frozen.push(format!("{{{force},{inner}}}"));
        frozen.push(format!(r#"{{"{name}":{body}}}"#));
        // Lenient bodies ignore it: the frame is still only what it was.
        let start = format!(r#"{{"{name}":{{"#);
        let ignored = doc.replacen(&start, &format!("{start}{force},"), 1);
        let parsed = decode_first_frame(ignored.as_bytes());
        match *name {
            "stopGracefully" => assert_eq!(parsed, Err(ProtoError::Schema)),
            _ => assert_eq!(parsed, decode_first_frame(doc.as_bytes())),
        }
        assert!(decode_request(ignored.as_bytes()).is_err());
    }
    for doc in &frozen {
        assert!(decode_first_frame(doc.as_bytes()).is_err(), "{doc}");
        assert!(
            doc == &req_doc(body) || decode_request(doc.as_bytes()).is_err(),
            "{doc}"
        );
    }
    assert!(!FIRST_FRAMES.iter().any(|(_, doc)| doc.contains("orce")));

    // As a command, only with exactly its own argument.
    for bad in [
        r#"{"shutdownForce":{}}"#,
        r#"{"shutdownForce":null}"#,
        r#"{"shutdownForce":6}"#,
        r#"{"shutdownForce":[6]}"#,
        r#"{"shutdownForce":{"unsavedRevision":null,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":"6","uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":6.0,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":-6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":9007199254740992,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false,"unsavedRevision":6}}"#,
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false,"force":true}}"#,
        r#"{"shutdownForce":{"revision":6}}"#,
        r#"{"shutdownForced":{"unsavedRevision":6}}"#,
        r#"{"shutdown":{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}}"#,
        r#"{"shutdown":{},"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false},"shutdown":{}}"#,
    ] {
        assert!(decode_request(req_doc(bad).as_bytes()).is_err(), "{bad}");
    }
    let max = r#"{"shutdownForce":{"unsavedRevision":9007199254740991,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#;
    assert!(decode_request(req_doc(max).as_bytes()).is_ok());
}

/// A commit without everything that the owner confirmed is never accepted.
#[test]
fn a_commit_is_only_accepted_for_a_confirmation() {
    let request = parse_request(
        r#"{"shutdownForce":{"unsavedRevision":6,"uncertain":false,"protectionBehind":false,"missedRejections":{"missing":0,"maybeMissing":0},"shutdownFailed":false}}"#,
    );
    let (_, forced) = ok_results()
        .into_iter()
        .find(|(name, _)| *name == "shutdownForced")
        .unwrap();
    assert!(forced.contains("shutdownForced"));
    let reply = decode_response(ok_doc(&forced).as_bytes()).unwrap();
    let wrong = Attempt::Unconfirmed(AttemptProblem::WrongAnswer);
    assert_eq!(judge_reply(SentRequest::of(&request), reply), wrong);
}

// ---- hidden duplicates (appendix A15) ----------------------------------------------------------

fn with_connections(mut r: DeviceInput<'static>, connections: usize) -> DeviceInput<'static> {
    r.connection_count = connections;
    r
}

/// Hidden records, any active, any unsaved, connections, and whether that is a minimum.
type Hidden = (u64, bool, bool, u32, bool);

fn hidden_of(page: &DevicesPage) -> Hidden {
    let d = shown(page);
    let h = d.hidden;
    (
        h.count.get(),
        h.any_active,
        h.any_unsaved,
        d.connection_count,
        d.connection_count_is_minimum,
    )
}

#[test]
fn hidden_duplicates_are_described_and_never_hide_a_connection() {
    let saved = || revoked_record("Saved", 1, SaveState::Saved);
    let behind = || revoked_record("Behind", 1, SaveState::SavedRollbackProtectionBehind);
    let pending = || revoked_record("Pending", 1, SaveState::Pending);
    let unknown = || revoked_record("Unknown", 1, SaveState::Unknown);
    type Make = Box<dyn Fn() -> Vec<DeviceInput<'static>>>;
    let cases: Vec<(Make, Hidden)> = vec![
        (Box::new(|| vec![record(DEV)]), (0, false, false, 1, false)),
        // The shown record is revoked, and has no connection. The hidden active one has.
        (
            Box::new(move || {
                vec![
                    with_connections(saved(), 0),
                    with_connections(record(DEV), 3),
                ]
            }),
            (1, true, false, 3, true),
        ),
        // `unknown` is shown. The hidden ones are unsaved, or not.
        (
            Box::new(move || vec![unknown(), pending(), saved()]),
            (2, false, true, 1, true),
        ),
        (
            Box::new(move || {
                let records = [unknown(), saved(), behind()];
                records.map(|r| with_connections(r, 0)).into()
            }),
            (2, false, false, 0, false),
        ),
        // Two unsaved ones: the one that isn't shown still counts. The same for two active ones.
        (
            Box::new(move || vec![unknown(), unknown()]),
            (1, false, true, 1, true),
        ),
        (
            Box::new(|| {
                let records = [record(DEV), record(DEV)];
                records.map(|r| with_connections(r, 0)).into()
            }),
            (1, true, false, 0, false),
        ),
        (
            Box::new(move || {
                vec![
                    with_connections(record(DEV), 2),
                    with_connections(pending(), 5),
                    with_connections(saved(), 1),
                    with_connections(record(DEV), 0),
                ]
            }),
            (3, true, false, 5, true),
        ),
        // A number that can't be sent is a minimum too.
        (
            Box::new(|| vec![with_connections(record(DEV), usize::MAX)]),
            (0, false, false, u32::MAX, true),
        ),
    ];
    for (n, (make, expected)) in cases.iter().enumerate() {
        let len = make().len();
        let reference = only_page_of(make());
        assert_eq!(hidden_of(&reference), *expected, "case {n}");
        // Each hidden record is in `omitted` exactly once.
        assert_eq!(u64::from(reference.omitted), expected.0, "case {n}");
        assert_eq!(expected.0 as usize, len - 1);
        for order in permutations(len) {
            let mut records: Vec<_> = make().into_iter().map(Some).collect();
            let records = order.iter().map(|i| records[*i].take().unwrap());
            let page = only_page_of(records.collect());
            assert_eq!(page, reference, "case {n}, order {order:?}");
        }
    }

    // With IDs that can't be sent: every record is either shown or omitted, on every page.
    let records = || {
        vec![
            record("bad"),
            record(DEV),
            record(DEV_LOW),
            record(DEV),
            record(""),
            record(DEV),
        ]
    };
    let mut after = None;
    let mut hidden = Vec::new();
    for _ in 0..2 {
        let page = DevicesPage::build(9, records(), after, limit(1));
        let page = devices_over_the_wire(page);
        assert_eq!(page.omitted, 4);
        hidden.push(shown(&page).hidden.count.get());
        after = page.next_after;
    }
    assert_eq!((hidden, after), (vec![0, 2], None));
}

// ---- the golden table of the daemon's ends (appendix A29, 4.2) -----------------------------------
//
// `docs/design/shutdown-endings.json` lists, for every daemon shutdown phase and for the flags
// that decide its end, the ending and the exit code. This crate checks it against the copy of
// the daemon's `ending` above and against what a client reads from the same state.
// **The daemon crate will test against the same file later** (at the next daemon change), so
// that the daemon, this copy and the protocol can't drift apart. Change the file only together
// with the daemon's `ending`.

/// Every flag that a row can list, in the order of the file. `exitBlocker` and `storeClosed`
/// belong to the protocol: the daemon's `ending` doesn't read them.
const GOLDEN_FLAGS: [&str; 9] = [
    "unsaved",
    "uncertain",
    "savingStopped",
    "missing",
    "maybeMissing",
    "protectionBehind",
    "shutdownFailed",
    "exitBlocker",
    "storeClosed",
];

/// The name of the ending in the file, for a phase and a state of the daemon.
fn golden_ending(phase: DaemonPhase, view: &DaemonView) -> &'static str {
    if !phase.is_over() {
        return "none";
    }
    match daemon_ending(phase, view) {
        DaemonEnding::Forced => "forced",
        DaemonEnding::Abandoned => "abandoned",
        DaemonEnding::Unsaved => "unsaved",
        DaemonEnding::SavingFailed if daemon_audit_only(phase, view) => "auditEntriesOnly",
        DaemonEnding::SavingFailed => "savingFailed",
        DaemonEnding::ProtectionBehind => "protectionBehind",
        DaemonEnding::Clean => "clean",
        DaemonEnding::NotOver => unreachable!("{phase:?} is over"),
    }
}

/// What the protocol must say for the ending, if it can read it in full.
fn golden_meaning(ending: &str) -> Option<ShutdownMeaning> {
    use SavingFailure::{AuditEntriesOnly, RecordsMayBeMissing};
    use ShutdownMeaning as M;
    Some(match ending {
        "forced" => M::Forced,
        "abandoned" => M::Abandoned,
        "unsaved" => M::ClosedUnsaved,
        "savingFailed" => M::ClosedSavingFailed(RecordsMayBeMissing),
        "auditEntriesOnly" => M::ClosedSavingFailed(AuditEntriesOnly),
        "protectionBehind" => M::ClosedProtectionBehind,
        "clean" => M::ClosedClean,
        "unclear" => M::Unclear,
        "none" => return None,
        other => panic!("unknown ending {other}"),
    })
}

/// The daemon's state for these flags. A lock whose protection is behind isn't a flag of the
/// file: `protectionBehind` stands for it.
fn golden_view(flags: &[&str]) -> DaemonView {
    let on = |name: &str| flags.contains(&name);
    DaemonView {
        unsaved: on("unsaved"),
        warning: false,
        uncertain: on("uncertain"),
        protection_behind: on("protectionBehind"),
        saving_stopped: on("savingStopped"),
        missing: on("missing").into(),
        maybe_missing: on("maybeMissing").into(),
        shutdown_failed: on("shutdownFailed"),
    }
}

/// One row of the file: phase, flags, ending and exit code.
type GoldenRow<'a> = (DaemonPhase, Vec<&'a str>, &'a str, Option<u8>);

/// Each row of one list of the file.
fn golden_rows<'a>(doc: &'a serde_json::Value, list: &str) -> Vec<GoldenRow<'a>> {
    let rows = doc[list]
        .as_array()
        .unwrap_or_else(|| panic!("no list {list}"));
    rows.iter()
        .map(|row| {
            let phase = row["phase"].as_str().unwrap();
            let phase = DaemonPhase::ALL
                .into_iter()
                .find(|p| p.wire().as_str() == phase)
                .unwrap_or_else(|| panic!("unknown phase {phase}"));
            let flags: Vec<&str> = row["flags"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap())
                .collect();
            // Only known flags, each once, in the order of the file.
            let positions: Vec<_> = flags
                .iter()
                .map(|f| GOLDEN_FLAGS.iter().position(|g| g == f).unwrap())
                .collect();
            assert!(positions.windows(2).all(|w| w[0] < w[1]), "{flags:?}");
            let ending = row["ending"].as_str().unwrap();
            let code = match &row["exitCode"] {
                serde_json::Value::Null => None,
                code => Some(u8::try_from(code.as_u64().unwrap()).unwrap()),
            };
            (phase, flags, ending, code)
        })
        .collect()
}

/// The path of the file, relative to this crate.
fn golden_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/design/shutdown-endings.json")
}

/// The copy of the daemon's `ending` and this version's client agree with every row of the file.
/// `rows` are states that the daemon can have. `unclearRows` are states that it never sends (a
/// closed lifecycle without a closed store, or with an exit blocker): the daemon's test must
/// skip them, and the client says `Unclear` for each, with no code.
#[test]
fn the_golden_table_of_endings_agrees_with_the_mirror_and_the_client() {
    use ShutdownMeaning as M;
    let path = golden_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["version"], 1);
    let rows = golden_rows(&doc, "rows");
    let unclear = golden_rows(&doc, "unclearRows");
    assert!(rows.len() + unclear.len() <= 301, "keep the file small");

    let mut seen = std::collections::BTreeSet::new();
    let mut codes = std::collections::BTreeSet::new();
    let mut endings = std::collections::BTreeSet::new();
    for (phase, flags, ending, code) in &rows {
        let why = format!("{phase:?} {flags:?}");
        assert!(
            seen.insert((phase.wire().as_str(), flags.clone())),
            "twice: {why}"
        );
        let view = golden_view(flags);
        // What the daemon does: the copy of its `ending`.
        assert_eq!(golden_ending(*phase, &view), *ending, "{why}");
        let daemon = phase
            .is_over()
            .then(|| daemon_exit_code(daemon_ending(*phase, &view)));
        assert_eq!(daemon, *code, "{why}");
        // A daemon has a closed store exactly in the four closed phases, and no exit blocker
        // there.
        let closed = CLOSED_LIFECYCLES.contains(&phase.wire());
        assert_eq!(flags.contains(&"storeClosed"), closed, "{why}");
        assert!(!flags.contains(&"exitBlocker") || !closed, "{why}");
        // What a client reads from the same state, in every state reply.
        let saving = if view.saving_stopped { "true" } else { "false" };
        for kind in STATE_KINDS {
            let state = (closed, flags.contains(&"exitBlocker"));
            let text = view.doc_with(kind, phase.wire().as_str(), saving, state);
            let meaning = parse_state(&text).meaning;
            match golden_meaning(ending) {
                Some(expected) => assert_eq!(meaning, expected, "{kind} {why}"),
                None => {
                    let before = [M::Running, M::InProgress, M::ShutdownFailed, M::Unclear];
                    assert!(before.contains(&meaning), "{kind} {why}: {meaning:?}");
                }
            }
            assert_eq!(meaning.daemon_exit_code(), *code, "{kind} {why}");
        }
        codes.insert(*code);
        endings.insert(*ending);
    }
    // All of it: every phase, every code and every ending, and the boundary cases.
    for phase in DaemonPhase::ALL {
        assert!(rows.iter().any(|r| r.0 == phase), "{phase:?} has no row");
    }
    assert_eq!(
        codes.into_iter().collect::<Vec<_>>(),
        [None, Some(0), Some(3), Some(5), Some(6), Some(7)]
    );
    for ending in [
        "auditEntriesOnly",
        "savingFailed",
        "clean",
        "forced",
        "none",
    ] {
        assert!(endings.contains(ending), "{endings:?}");
    }
    let has = |phase, flags: &[&str], ending: &str, code| {
        let row = rows.iter().find(|r| r.0 == phase && r.1 == flags);
        let found = row.map(|r| (r.2, r.3));
        assert_eq!(found, Some((ending, code)), "{phase:?} {flags:?}");
    };
    use DaemonPhase::{Closed, ClosedUnsaved, Closing, Draining};
    // Audit entries alone are 7 with the shorter text, and anything more is the longer one.
    has(
        Closed,
        &["missing", "storeClosed"],
        "auditEntriesOnly",
        Some(7),
    );
    has(
        Closed,
        &["savingStopped", "storeClosed"],
        "savingFailed",
        Some(7),
    );
    // `closedUnsaved` is 5 with nothing listed, and with only an uncertain result.
    has(ClosedUnsaved, &["storeClosed"], "unsaved", Some(5));
    has(
        ClosedUnsaved,
        &["uncertain", "storeClosed"],
        "unsaved",
        Some(5),
    );
    // The clean end is only this one.
    has(Closed, &["storeClosed"], "clean", Some(0));
    // No code before the end.
    has(Closing, &[], "none", None);
    has(Draining, &["unsaved"], "none", None);

    // States that a daemon never sends.
    for (phase, flags, ending, code) in &unclear {
        let why = format!("{phase:?} {flags:?}");
        let closed = CLOSED_LIFECYCLES.contains(&phase.wire());
        let store = flags.contains(&"storeClosed");
        let blocker = flags.contains(&"exitBlocker");
        assert!(closed && (!store || blocker), "{why}");
        assert_eq!((*ending, *code), ("unclear", None), "{why}");
        let view = golden_view(flags);
        let saving = if view.saving_stopped { "true" } else { "false" };
        for kind in STATE_KINDS {
            let text = view.doc_with(kind, phase.wire().as_str(), saving, (store, blocker));
            assert_eq!(parse_state(&text).meaning, M::Unclear, "{kind} {why}");
        }
    }
    for lifecycle in CLOSED_LIFECYCLES {
        let phase = daemon_phase(lifecycle);
        assert!(
            unclear.iter().any(|r| r.0 == phase),
            "{phase:?} has no unclear row"
        );
    }
}

/// S5-2 review #3: rooms are listed (a read) and removed (a change, so only in an `Action`) on
/// the PC. A room ID is exactly `room-` and 32 lowercase hex digits.
#[test]
fn room_ids_are_checked_and_room_remove_is_a_change() {
    let good = r#"{"roomRemove":{"roomId":"room-0123456789abcdef0123456789abcdef"}}"#;
    assert_eq!(effect(&parse_request(good).cmd), Effect::Change);
    assert_eq!(
        effect(&parse_request(r#"{"roomsList":{}}"#).cmd),
        Effect::Read
    );
    for bad in [
        "room-0123",
        "room-0123456789ABCDEF0123456789abcdef",
        "room-0123456789abcdef0123456789abcdeg",
        "prof-0123456789abcdef0123456789abcdef",
        "room-0123456789abcdef0123456789abcdef0",
    ] {
        let doc = req_doc(&format!(r#"{{"roomRemove":{{"roomId":"{bad}"}}}}"#));
        assert!(decode_request(doc.as_bytes()).is_err(), "{bad}");
    }
    assert!(decode_request(req_doc(r#"{"roomsList":{"x":1}}"#).as_bytes()).is_err());
}

/// A review answers an update or a reapproval only if it is the review of the profile that the
/// command names: the review of another profile (same action) is a wrong answer.
#[test]
fn a_review_of_another_profile_does_not_answer_an_update() {
    let other = EXEC_REVIEW.replace(
        r#""profileId":"exec-0123456789abcdef0123456789abcdef""#,
        r#""profileId":"exec-fedcba9876543210fedcba9876543210""#,
    );
    assert_ne!(other, EXEC_REVIEW);
    let (_, update) = one_of_each_command()
        .into_iter()
        .find(|(name, _)| *name == "execProfileUpdate")
        .unwrap();
    let doc = ok_doc(&format!(r#"{{"execProfileReview":{other}}}"#));
    let reply = decode_response(doc.as_bytes()).unwrap();
    let sent = SentRequest::of(&update);
    assert!(!sent.may_answer(reply.instance_id, &reply.result));
    let own = ok_doc(&format!(r#"{{"execProfileReview":{EXEC_REVIEW}}}"#));
    let reply = decode_response(own.as_bytes()).unwrap();
    assert!(sent.may_answer(reply.instance_id, &reply.result));
}

/// Folder labels: `""` (none) or the name rules, at most 64 bytes, nothing that looks like a path;
/// at most 16. A profile view never has more labels than folders.
#[test]
fn exec_cwd_labels_are_checked_on_the_wire() {
    let set = |labels: &str| {
        req_doc(&format!(
            r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":{labels},"expectedDigest":"{EXEC_DIGEST}"}}}}"#
        ))
    };
    let long_ok = format!(r#"["{}"]"#, "a".repeat(64));
    // Kept as typed: the rule only refuses separators, so these are not "paths" (decided, not
    // widened).
    for ok in [
        r#"[]"#,
        r#"[""]"#,
        r#"["앱","","문서"]"#,
        r#"["","",""]"#,
        long_ok.as_str(),
        r#"["a／b"]"#,
        r#"["a＼b"]"#,
        r#"[".."]"#,
        r#"["C："]"#,
        r#"["D 드라이브"]"#,
    ] {
        let r = decode_request(set(ok).as_bytes()).unwrap();
        let Command::ExecProfileCwdLabelsSet(l) = r.cmd else {
            panic!("{ok}");
        };
        assert_eq!(l.profile_id.as_str(), EXEC_ID);
        assert_eq!(l.expected_digest.as_str(), EXEC_DIGEST);
    }
    let too_long = format!(r#"["{}"]"#, "a".repeat(65));
    let seventeen = format!("[{}]", vec![r#""x""#; 17].join(","));
    for bad in [
        too_long.as_str(),
        seventeen.as_str(),
        r#"["a/b"]"#,
        r#"["a\b"]"#,
        r#"["C:"]"#,
        r#"["a\nb"]"#,
        r#"["a\u202eb"]"#,
        r#"["a\u200bb"]"#,
        r#"["  "]"#,
        r#"["😀"]"#,
        r#"[1]"#,
        r#"null"#,
        // The same label on two folders.
        r#"["앱","앱"]"#,
        r#"["앱","","앱"]"#,
    ] {
        assert!(decode_request(set(bad).as_bytes()).is_err(), "{bad}");
    }
    // Without the labels, without the digest, a digest of another form, or another key:
    // refused.
    for missing in [
        format!(
            r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","expectedDigest":"{EXEC_DIGEST}"}}}}"#
        ),
        format!(r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":[]}}}}"#),
        format!(
            r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":[],"expectedDigest":null}}}}"#
        ),
        format!(
            r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":[],"expectedDigest":"abab"}}}}"#
        ),
        format!(
            r#"{{"execProfileCwdLabelsSet":{{"profileId":"{EXEC_ID}","cwdLabels":[],"expectedDigest":"{EXEC_DIGEST}","x":1}}}}"#
        ),
    ] {
        assert!(
            decode_request(req_doc(&missing).as_bytes()).is_err(),
            "{missing}"
        );
    }

    // A view: the labels are required, and never more than the folders.
    let page = |view: &str| {
        ok_doc(&format!(
            r#"{{"execProfiles":{{"items":[{view}],"omitted":0,"nextAfter":null}}}}"#
        ))
    };
    assert!(decode_response(page(EXEC_VIEW).as_bytes()).is_ok());
    let more = EXEC_VIEW.replace(r#""cwdLabels":["앱"]"#, r#""cwdLabels":["앱","둘"]"#);
    assert!(decode_response(page(&more).as_bytes()).is_err());
    let none = EXEC_VIEW.replace(r#""cwdLabels":["앱"],"#, "");
    assert!(decode_response(page(&none).as_bytes()).is_err());
    let path = EXEC_VIEW.replace(r#""cwdLabels":["앱"]"#, r#""cwdLabels":["D:\w"]"#);
    assert!(decode_response(page(&path).as_bytes()).is_err());
    // No folder (a group-chat profile): no label either.
    let bare = EXEC_VIEW.replace(
        r#""cwdChoices":["\\\\?\\D:\\work\\app"],"cwdLabels":["앱"]"#,
        r#""cwdChoices":[],"cwdLabels":[]"#,
    );
    assert_ne!(bare, EXEC_VIEW);
    assert!(decode_response(page(&bare).as_bytes()).is_ok());
    let label = bare.replace(r#""cwdLabels":[]"#, r#""cwdLabels":["앱"]"#);
    assert!(decode_response(page(&label).as_bytes()).is_err());
    // A registration without folders.
    let spec = EXEC_SPEC.replace(r#""cwdChoices":["D:\\work\\app","D:\\work\\lib"]"#, r#""cwdChoices":[]"#);
    assert_ne!(spec, EXEC_SPEC);
    let create = format!(r#"{{"execProfileCreate":{{"spec":{spec},"confirm":null}}}}"#);
    assert!(decode_request(req_doc(&create).as_bytes()).is_ok(), "{create}");
}

// ------------------------------------------------------------------------------------------
// J2, J3, J4, B5, L4, H4: the PC's activity view, ending the CLIs, key replacement, retention.
// ------------------------------------------------------------------------------------------

const ROOM: &str = "room-0123456789abcdef0123456789abcdef";

/// The new commands, one of each, by name.
fn pc_commands() -> Vec<(&'static str, String)> {
    vec![
        (
            "sshKeyReplace",
            format!(r#"{{"sshKeyReplace":{{"keyId":"{KEY_ID}","path":"D:\\keys\\new_key"}}}}"#),
        ),
        ("pcActivity", r#"{"pcActivity":{}}"#.to_owned()),
        (
            "cliSessionsEndAll",
            r#"{"cliSessionsEndAll":{}}"#.to_owned(),
        ),
        ("retentionGet", r#"{"retentionGet":{}}"#.to_owned()),
        (
            "retentionSet",
            r#"{"retentionSet":{"historyDays":30,"auditDays":null}}"#.to_owned(),
        ),
        (
            "historyClear",
            format!(r#"{{"historyClear":{{"roomId":"{ROOM}"}}}}"#),
        ),
    ]
}

fn pc_activity_doc() -> String {
    t(&format!(
        r#"{{"pcActivity":{{"failures":[{{"at":1700000000,"reason":"revoked","source":"192.168.0.7","count":3}},{{"at":null,"reason":"tls","source":"fe80::1","count":1}}],"failureTotals":{{"tls":1,"tlsTimeout":0,"revoked":3,"expired":0,"unknownDevice":0}},"aiEnabled":true,"aiRooms":[{{"roomId":"{ROOM}","name":"앱","profileId":"{EXEC_ID}","profileName":"Claude","creatorDeviceId":"<DEV>","phase":"active","since":1700000100,"pendingApprovals":2,"leaseHolder":"<DEV>"}}],"aiOmitted":0}}}}"#
    ))
}

#[test]
fn the_pc_commands_decode_and_are_reads_or_changes() {
    for (name, cmd) in pc_commands() {
        let req = parse_request(&cmd);
        let expected = match name {
            "pcActivity" | "retentionGet" => Effect::Read,
            _ => Effect::Change,
        };
        assert_eq!(effect(&req.cmd), expected, "{name}");
        // An unknown key or a missing one is refused.
        let extra = cmd.replacen("}}", r#","more":1}}"#, 1);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
    // Retention periods out of range don't decode.
    for bad in [0, 3651] {
        let doc = req_doc(&format!(
            r#"{{"retentionSet":{{"historyDays":{bad},"auditDays":null}}}}"#
        ));
        assert!(decode_request(doc.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn the_pc_results_answer_only_their_own_command() {
    let answers = [
        ("pcActivity", pc_activity_doc()),
        (
            "retentionGet",
            r#"{"retention":{"historyDays":null,"auditDays":365}}"#.to_owned(),
        ),
        (
            "sshKeyReplace",
            format!(r#"{{"configSaved":{{"change":{{"sshKeyReplaced":{SSH_KEY_VIEW}}},"save":"saved"}}}}"#),
        ),
        (
            "cliSessionsEndAll",
            r#"{"configSaved":{"change":{"cliSessionsEnded":{"count":2}},"save":"saved"}}"#
                .to_owned(),
        ),
        (
            "retentionSet",
            r#"{"configSaved":{"change":{"retentionSaved":{"historyDays":30,"auditDays":null}},"save":"saved"}}"#
                .to_owned(),
        ),
        (
            "historyClear",
            format!(r#"{{"configSaved":{{"change":{{"historyCleared":{{"roomId":"{ROOM}"}}}},"save":"saved"}}}}"#),
        ),
    ];
    for (command, cmd) in pc_commands().into_iter().chain(commands()) {
        let request = parse_request(&cmd);
        for (owner, ok) in &answers {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            let fits = *owner == command;
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                fits,
                "{command} {owner}"
            );
            let attempt = judge_reply(sent, reply);
            assert_eq!(
                matches!(attempt, Attempt::Answered(_)),
                fits,
                "{command} {owner}"
            );
        }
    }
}

#[test]
fn what_each_refusal_of_a_pc_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = pc_commands().into_iter().find(|(n, _)| *n == name).unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    // A running room: only the history clear certainly did nothing.
    assert!(not_run("historyClear", "roomRunning"));
    assert!(!not_run("cliSessionsEndAll", "roomRunning"));
    assert!(not_run("historyClear", "itemNotFound"));
    assert!(not_run("sshKeyReplace", "itemNotFound"));
    assert!(not_run("sshKeyReplace", "keyNotEncrypted"));
    assert!(not_run("sshKeyReplace", "fileUnreadable"));
    assert!(not_run("retentionSet", "invalidSetting"));
    // A new key loosens: refused during the lock. Ending the CLIs never is.
    assert!(not_run("sshKeyReplace", "configLocked"));
    assert!(!not_run("cliSessionsEndAll", "configLocked"));
    assert!(!not_run("retentionSet", "configLocked"));
    assert!(!not_run("historyClear", "configLocked"));
    for name in [
        "sshKeyReplace",
        "cliSessionsEndAll",
        "retentionSet",
        "historyClear",
    ] {
        assert!(not_run(name, "configNotSaved"), "{name}");
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
        assert!(not_run(name, "rateLimited"), "{name}");
    }
    // The reads are safe to repeat.
    for name in ["pcActivity", "retentionGet"] {
        assert!(not_run(name, "rateLimited"), "{name}");
    }
}

// ------------------------------------------------------------------------------------------
// SEC-KEY-*: the server key and the Device CA.
// ------------------------------------------------------------------------------------------

fn key_commands() -> Vec<(&'static str, String)> {
    vec![
        ("serverKeysGet", r#"{"serverKeysGet":{}}"#.to_owned()),
        ("serverCertRenew", r#"{"serverCertRenew":{}}"#.to_owned()),
        ("serverKeyPrepare", r#"{"serverKeyPrepare":{}}"#.to_owned()),
        ("serverKeyCancel", r#"{"serverKeyCancel":{}}"#.to_owned()),
        (
            "serverKeyActivate",
            t(r#"{"serverKeyActivate":{"fingerprint":"<FP>"}}"#),
        ),
        ("deviceCaReset", r#"{"deviceCaReset":{}}"#.to_owned()),
    ]
}

#[test]
fn sec_key_commands_decode_and_are_reads_or_changes() {
    for (name, cmd) in key_commands() {
        let req = parse_request(&cmd);
        let expected = if name == "serverKeysGet" {
            Effect::Read
        } else {
            Effect::Change
        };
        assert_eq!(effect(&req.cmd), expected, "{name}");
        let extra = cmd.replacen("}}", r#","more":1}}"#, 1);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
    // A fingerprint that is not one doesn't decode.
    let bad = req_doc(r#"{"serverKeyActivate":{"fingerprint":"md5:x"}}"#);
    assert!(decode_request(bad.as_bytes()).is_err());
}

#[test]
fn sec_key_results_answer_only_their_own_command() {
    let cert = r#"{"notAfter":1800000000,"daysLeft":59,"renewDue":true,"keyChangePending":true}"#;
    let next = t(
        r#"{"fingerprint":"<FP>","preparedAt":1700000000,"until":1707776000,"activateBy":1705184000,"ackedDevices":1,"activeDevices":2}"#,
    );
    let answers = [
        (
            "serverKeysGet",
            t(&format!(
                r#"{{"serverKeys":{{"fingerprint":"<FP>","cert":{cert},"next":{next}}}}}"#
            )),
        ),
        (
            "serverCertRenew",
            r#"{"configSaved":{"change":{"serverCertRenewed":{"notAfter":1800000000}},"save":"saved"}}"#
                .to_owned(),
        ),
        (
            "serverKeyPrepare",
            format!(r#"{{"configSaved":{{"change":{{"serverKeyPrepared":{next}}},"save":"saved"}}}}"#),
        ),
        (
            "serverKeyCancel",
            t(r#"{"configSaved":{"change":{"serverKeyCancelled":{"fingerprint":"<FP>"}},"save":"saved"}}"#),
        ),
        (
            "serverKeyActivate",
            t(r#"{"configSaved":{"change":{"serverKeyActivated":{"fingerprint":"<FP>"}},"save":"saved"}}"#),
        ),
        (
            "deviceCaReset",
            t(r#"{"configSaved":{"change":{"deviceCaReplaced":{"revoked":3,"fingerprint":"<FP>"}},"save":"saved"}}"#),
        ),
    ];
    for (command, cmd) in key_commands().into_iter().chain(commands()) {
        let request = parse_request(&cmd);
        for (owner, ok) in &answers {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            let fits = *owner == command;
            assert_eq!(
                SentRequest::of(&request).may_answer(reply.instance_id, &reply.result),
                fits,
                "{command} {owner}"
            );
        }
    }
}

#[test]
fn what_each_refusal_of_a_key_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = key_commands()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    assert!(not_run("serverKeyPrepare", "alreadyExists"));
    assert!(not_run("serverKeyCancel", "notPending"));
    assert!(not_run("serverKeyActivate", "notPending"));
    assert!(not_run("serverKeyActivate", "fingerprintMismatch"));
    assert!(!not_run("serverKeyCancel", "fingerprintMismatch"));
    assert!(!not_run("deviceCaReset", "notPending"));
    assert!(!not_run("serverCertRenew", "alreadyExists"));
    // The CA-lost procedure only takes access: never refused by the lock.
    assert!(!not_run("deviceCaReset", "configLocked"));
    for name in [
        "serverCertRenew",
        "serverKeyPrepare",
        "serverKeyCancel",
        "serverKeyActivate",
        "deviceCaReset",
    ] {
        assert!(not_run(name, "configNotSaved"), "{name}");
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
    }
    // The words are what the GUI and the CLI ask for.
    assert_eq!(SERVER_KEY_ACTIVATE_WORD, "서버 키 교체");
    assert_eq!(DEVICE_CA_RESET_WORD, "모든 기기 다시 페어링");
}

// ------------------------------------------------------------------------------------------
// L8, L5: the sensitive column patterns and the encrypted backup.
// ------------------------------------------------------------------------------------------

const SHA: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PASSPHRASE: &str = "correct horse battery staple";

fn backup_commands() -> Vec<(&'static str, String)> {
    vec![
        (
            "profileSensitiveSet",
            format!(
                r#"{{"profileSensitiveSet":{{"profileId":"{PROFILE_ID}","patterns":["password","token*"]}}}}"#
            ),
        ),
        (
            "backupCreate",
            format!(
                r#"{{"backupCreate":{{"path":"D:\\backups\\a.agtbak","passphrase":"{PASSPHRASE}"}}}}"#
            ),
        ),
        (
            "backupInspect",
            format!(
                r#"{{"backupInspect":{{"path":"D:\\backups\\a.agtbak","passphrase":"{PASSPHRASE}"}}}}"#
            ),
        ),
        (
            "backupRestore",
            format!(
                r#"{{"backupRestore":{{"path":"D:\\backups\\a.agtbak","passphrase":"{PASSPHRASE}","sha256Confirm":"{SHA}"}}}}"#
            ),
        ),
    ]
}

const BACKUP_SUMMARY: &str = r#"{"createdAt":"2026-12-08T10:00:00Z","profiles":[{"profileId":"prof-0123456789abcdef0123456789abcdef","kind":"db","envLabel":"dev"}],"sshKeys":[{"keyId":"key-0123456789abcdef0123456789abcdef","name":"ops key","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"}],"sha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;

#[test]
fn backup_commands_decode_as_changes_and_are_strict() {
    for (name, cmd) in backup_commands() {
        let req = parse_request(&cmd);
        assert_eq!(effect(&req.cmd), Effect::Change, "{name}");
        let extra = cmd.replacen("}}", r#","more":1}}"#, 1);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
    // Patterns: lowercase ASCII, not only `*`, no `**`, at most 64 of at most 64 bytes.
    for bad in [
        r#"["Password"]"#,
        r#"["*"]"#,
        r#"["a**b"]"#,
        r#"[""]"#,
        r#"["pass word"]"#,
        r#"["pass-word"]"#,
    ] {
        let doc = req_doc(&format!(
            r#"{{"profileSensitiveSet":{{"profileId":"{PROFILE_ID}","patterns":{bad}}}}}"#
        ));
        assert!(decode_request(doc.as_bytes()).is_err(), "{bad}");
    }
    let many: Vec<String> = (0..65).map(|i| format!(r#""c{i}""#)).collect();
    let doc = req_doc(&format!(
        r#"{{"profileSensitiveSet":{{"profileId":"{PROFILE_ID}","patterns":[{}]}}}}"#,
        many.join(",")
    ));
    assert!(decode_request(doc.as_bytes()).is_err());
    let none = req_doc(&format!(
        r#"{{"profileSensitiveSet":{{"profileId":"{PROFILE_ID}","patterns":[]}}}}"#
    ));
    assert!(decode_request(none.as_bytes()).is_ok());
    // The passphrase: at least 12 characters (not bytes), no control character, at most 1024
    // bytes; missing or not a string is refused.
    let with = |pass: &str| {
        req_doc(&format!(
            r#"{{"backupInspect":{{"path":"D:\\b.bak","passphrase":{pass}}}}}"#
        ))
    };
    assert!(decode_request(with(r#""elevenchars""#).as_bytes()).is_err());
    assert!(decode_request(with(r#""twelve chars""#).as_bytes()).is_ok());
    assert!(decode_request(with(r#""열두글자열두글자열두글자""#).as_bytes()).is_ok());
    assert!(decode_request(with(r#""열한글자열한글자열한글""#).as_bytes()).is_err());
    assert!(decode_request(with(r#""twelve\u0007chars""#).as_bytes()).is_err());
    assert!(decode_request(with("null").as_bytes()).is_err());
    assert!(decode_request(with("123456789012").as_bytes()).is_err());
    let long = format!("\"{}\"", "a".repeat(1025));
    assert!(decode_request(with(&long).as_bytes()).is_err());
    let max = format!("\"{}\"", "a".repeat(1024));
    assert!(decode_request(with(&max).as_bytes()).is_ok());
    // A restore needs the file's SHA-256 in the one form.
    for bad in ["null", r#""abab""#, r#""SHA256:0123""#] {
        let doc = req_doc(&format!(
            r#"{{"backupRestore":{{"path":"D:\\b.bak","passphrase":"{PASSPHRASE}","sha256Confirm":{bad}}}}}"#
        ));
        assert!(decode_request(doc.as_bytes()).is_err(), "{bad}");
    }
    let missing = req_doc(&format!(
        r#"{{"backupRestore":{{"path":"D:\\b.bak","passphrase":"{PASSPHRASE}"}}}}"#
    ));
    assert!(decode_request(missing.as_bytes()).is_err());
    assert_eq!(BACKUP_RESTORE_WORD, "백업 복원");
}

/// The passphrase is never in a `Debug` text, and is not in the text of an error.
#[test]
fn the_backup_passphrase_is_never_shown() {
    for (name, cmd) in backup_commands() {
        let request = parse_request(&cmd);
        let shown = format!("{request:?} {:?}", request.cmd);
        assert!(!shown.contains(PASSPHRASE), "{name}: {shown}");
        if let Command::BackupRestore(r) = &request.cmd {
            let inner = format!("{r:?}");
            assert!(
                !inner.contains(PASSPHRASE) && inner.contains("redacted"),
                "{inner}"
            );
        }
    }
    let err = decode_request(
        req_doc(&format!(
            r#"{{"backupInspect":{{"path":"D:\\b.bak","passphrase":"{PASSPHRASE}","x":1}}}}"#
        ))
        .as_bytes(),
    )
    .unwrap_err();
    assert!(!format!("{err:?} {err}").contains(PASSPHRASE));
}

#[test]
fn the_backup_results_answer_only_their_own_command() {
    let answers = [
        (
            "profileSensitiveSet",
            format!(
                r#"{{"configSaved":{{"change":{{"profileSensitiveSaved":{{"profileId":"{PROFILE_ID}"}}}},"save":"saved"}}}}"#
            ),
        ),
        (
            "backupCreate",
            format!(
                r#"{{"configSaved":{{"change":{{"backupCreated":{BACKUP_SUMMARY}}},"save":"saved"}}}}"#
            ),
        ),
        (
            "backupInspect",
            format!(
                r#"{{"configSaved":{{"change":{{"backupInspected":{BACKUP_SUMMARY}}},"save":"saved"}}}}"#
            ),
        ),
        (
            "backupRestore",
            r#"{"configSaved":{"change":{"backupRestored":{"profiles":1,"sshKeys":1,"skipped":0}},"save":"saved"}}"#
                .to_owned(),
        ),
    ];
    for (command, cmd) in backup_commands()
        .into_iter()
        .chain(pc_commands())
        .chain(commands())
    {
        let request = parse_request(&cmd);
        for (owner, ok) in &answers {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            let fits = *owner == command;
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                fits,
                "{command} {owner}"
            );
            let attempt = judge_reply(sent, reply);
            assert_eq!(
                matches!(attempt, Attempt::Answered(_)),
                fits,
                "{command} {owner}"
            );
        }
    }
    // The summary is strict, and the lists are bounded.
    let bad = BACKUP_SUMMARY.replace(r#""sha256":"sha256:"#, r#""sha256":"sha1:"#);
    let doc = ok_doc(&format!(
        r#"{{"configSaved":{{"change":{{"backupInspected":{bad}}},"save":"saved"}}}}"#
    ));
    assert!(decode_response(doc.as_bytes()).is_err());
    let doc = ok_doc(&format!(
        r#"{{"configSaved":{{"change":{{"backupInspected":{}}},"save":"saved"}}}}"#,
        BACKUP_SUMMARY.replace(r#""kind":"db""#, r#""kind":"mongo""#)
    ));
    assert!(decode_response(doc.as_bytes()).is_err());
}

#[test]
fn what_each_refusal_of_a_backup_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = backup_commands()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    // The new code: only opening a file can get it.
    assert!(not_run("backupInspect", "wrongPassphrase"));
    assert!(not_run("backupRestore", "wrongPassphrase"));
    assert!(!not_run("backupCreate", "wrongPassphrase"));
    assert!(!not_run("profileSensitiveSet", "wrongPassphrase"));
    // A new file that exists, a file that can't be read.
    assert!(not_run("backupCreate", "alreadyExists"));
    assert!(not_run("backupCreate", "fileUnreadable"));
    assert!(not_run("backupInspect", "fileUnreadable"));
    assert!(not_run("backupRestore", "fileUnreadable"));
    assert!(not_run("backupInspect", "keyUnsupported"));
    assert!(not_run("backupRestore", "fingerprintMismatch"));
    assert!(!not_run("backupInspect", "fingerprintMismatch"));
    assert!(!not_run("backupCreate", "fingerprintMismatch"));
    // What a restore checks before it writes.
    for code in [
        "invalidProfile",
        "forbiddenTarget",
        "itemNotFound",
        "alreadyExists",
        "tooMany",
        "configLocked",
    ] {
        assert!(not_run("backupRestore", code), "{code}");
    }
    // The patterns: no such profile, a rule, and a dropped pattern during the lock.
    assert!(not_run("profileSensitiveSet", "itemNotFound"));
    assert!(not_run("profileSensitiveSet", "invalidProfile"));
    assert!(not_run("profileSensitiveSet", "configLocked"));
    assert!(!not_run("profileSensitiveSet", "fingerprintMismatch"));
    // The lock refuses a new backup, but not the look at a file.
    assert!(not_run("backupCreate", "configLocked"));
    assert!(!not_run("backupInspect", "configLocked"));
    for name in [
        "profileSensitiveSet",
        "backupCreate",
        "backupInspect",
        "backupRestore",
    ] {
        assert!(not_run(name, "configNotSaved"), "{name}");
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
        assert!(not_run(name, "rateLimited"), "{name}");
    }
}

// ------------------------------------------------------------------------------------------
// G5: the AI talk group's PC settings (PROTOCOL §12.5).
// ------------------------------------------------------------------------------------------

const AI_REVIEW: &str = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const AI_ICON: &str = "custom:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// `<EXEC>`, `<DIGEST>`, `<REVIEW>`, `<ICON>`.
fn ai(template: &str) -> String {
    template
        .replace("<EXEC>", EXEC_ID)
        .replace("<DIGEST>", EXEC_DIGEST)
        .replace("<REVIEW>", AI_REVIEW)
        .replace("<ICON>", AI_ICON)
}

/// One or more of each new command, by name.
fn ai_commands() -> Vec<(&'static str, String)> {
    vec![
        ("aiSettingsGet", r#"{"aiSettingsGet":{}}"#.to_owned()),
        (
            "aiSettingsSet",
            r#"{"aiSettingsSet":{"rootPath":"D:\\ai","expectedRevision":0,"confirm":null}}"#
                .to_owned(),
        ),
        (
            "aiSettingsSet",
            ai(
                r#"{"aiSettingsSet":{"rootPath":"D:\\ai","expectedRevision":3,"confirm":{"word":"루트 변경","review":"<REVIEW>"}}}"#,
            ),
        ),
        (
            "execProfileAgentSet",
            ai(
                r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":"claude","adapterKind":"claude","icon":"preset:claude","expectedDigest":"<DIGEST>"}}"#,
            ),
        ),
        (
            "execProfileAgentSet",
            ai(
                r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":null,"adapterKind":"generic","icon":null,"expectedDigest":"<DIGEST>"}}"#,
            ),
        ),
        (
            "execProfileModelSet",
            ai(
                r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"sonnet","modelArgs":["--model","{model}"],"mcp":{"on":true,"rw":true},"expectedDigest":"<DIGEST>","confirm":null}}"#,
            ),
        ),
        (
            "execProfileModelSet",
            ai(
                r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":{"on":true,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
            ),
        ),
        (
            "execProfileModelSet",
            ai(
                r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"choices","model":null,"modelArgs":null,"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":{"word":"재승인","review":"<REVIEW>"}}}"#,
            ),
        ),
        (
            "aiModelCatalogGet",
            r#"{"aiModelCatalogGet":{"adapterKind":"codex"}}"#.to_owned(),
        ),
        (
            "aiAgentIconSet",
            ai(
                r#"{"aiAgentIconSet":{"profileId":"<EXEC>","source":{"preset":{"id":"preset:7"}},"expectedDigest":"<DIGEST>"}}"#,
            ),
        ),
        (
            "aiAgentIconSet",
            ai(
                r#"{"aiAgentIconSet":{"profileId":"<EXEC>","source":{"file":{"absolutePath":"D:\\icons\\a.png"}},"expectedDigest":"<DIGEST>"}}"#,
            ),
        ),
        (
            "aiAgentIconClear",
            ai(r#"{"aiAgentIconClear":{"profileId":"<EXEC>","expectedDigest":"<DIGEST>"}}"#),
        ),
        (
            "aiParticipantsList",
            r#"{"aiParticipantsList":{}}"#.to_owned(),
        ),
        ("aiProjectsList", r#"{"aiProjectsList":{}}"#.to_owned()),
    ]
}

const AI_PARTICIPANT: &str = r#"{"profileId":"<EXEC>","name":"Claude","handle":"claude","adapterKind":"claude","icon":"<ICON>","cwdPolicy":"choices","model":"sonnet","modelArgs":["--model","{model}"],"mcp":{"on":true,"rw":false},"digest":"<DIGEST>","participant":true,"state":"unknown"}"#;

/// Every new success, with the command that may get it.
fn ai_answers() -> Vec<(&'static str, &'static str, String)> {
    let saved = |done: &str, body: &str| {
        format!(r#"{{"configSaved":{{"change":{{"{done}":{body}}},"save":"saved"}}}}"#)
    };
    vec![
        (
            "aiSettingsGet",
            "aiSettings",
            r#"{"aiSettings":{"rootPath":"D:\\ai","revision":3}}"#.to_owned(),
        ),
        (
            "aiSettingsGet",
            "aiSettings",
            r#"{"aiSettings":{"rootPath":null,"revision":0}}"#.to_owned(),
        ),
        (
            "aiSettingsSet",
            "aiRootReview",
            ai(r#"{"aiRootReview":{"rootPath":"D:\\ai","warnings":["canonical_differs","owner_not_current_user"],"runningLanes":2,"lanesEnd":true,"word":"루트 변경","review":"<REVIEW>"}}"#),
        ),
        (
            "aiSettingsSet",
            "aiRootRefused",
            r#"{"aiRootRefused":{"reason":"root_forbidden","forbidden":"home"}}"#.to_owned(),
        ),
        (
            "aiSettingsSet",
            "aiRootRefused",
            r#"{"aiRootRefused":{"reason":"root_not_absolute","forbidden":null}}"#.to_owned(),
        ),
        (
            "aiSettingsSet",
            "configSaved",
            saved(
                "aiSettingsSaved",
                r#"{"revision":4,"rootChanged":true,"lanesEnded":2}"#,
            ),
        ),
        (
            "execProfileAgentSet",
            "configSaved",
            saved("execProfileAgentSaved", &ai(r#"{"profileId":"<EXEC>"}"#)),
        ),
        (
            "execProfileModelSet",
            "execModelReview",
            ai(r#"{"execModelReview":{"profileId":"<EXEC>","name":"Claude","oldCwdPolicy":"choices","oldModel":null,"oldModelArgs":null,"cwdPolicy":"root","model":"sonnet","modelArgs":["--model","{model}"],"oldMcp":{"on":false,"rw":false},"mcp":{"on":true,"rw":true},"sessionsEnd":true,"featuresOn":[],"word":"재승인","review":"<REVIEW>"}}"#),
        ),
        (
            "execProfileModelSet",
            "execModelReview",
            ai(r#"{"execModelReview":{"profileId":"<EXEC>","name":"Claude","oldCwdPolicy":"choices","oldModel":null,"oldModelArgs":null,"cwdPolicy":"choices","model":null,"modelArgs":null,"oldMcp":{"on":true,"rw":true},"mcp":{"on":true,"rw":true,"browser":true},"sessionsEnd":true,"featuresOn":["mcp_server","mcp_browser","browser_credentials","browser_live_view"],"word":"재승인","review":"<REVIEW>"}}"#),
        ),
        (
            "execProfileModelSet",
            "configSaved",
            saved("execProfileModelSaved", &ai(r#"{"profileId":"<EXEC>"}"#)),
        ),
        (
            "execProfileModelSet",
            "configSaved",
            saved(
                "execProfileModelSavedSwitchesOff",
                &ai(r#"{"profileId":"<EXEC>","featuresOff":["mcp_browser","browser_credentials"]}"#),
            ),
        ),
        (
            "aiModelCatalogGet",
            "aiModelCatalog",
            r#"{"aiModelCatalog":{"adapterKind":"codex","suggestedModels":[],"defaultModelArgs":["--model","{model}"],"catalogRefresh":false,"verified":false}}"#
                .to_owned(),
        ),
        (
            "aiAgentIconSet",
            "configSaved",
            saved(
                "aiAgentIconSaved",
                &ai(r#"{"profileId":"<EXEC>","icon":"<ICON>"}"#),
            ),
        ),
        (
            "aiAgentIconClear",
            "configSaved",
            saved("aiAgentIconCleared", &ai(r#"{"profileId":"<EXEC>"}"#)),
        ),
        (
            "aiParticipantsList",
            "aiParticipants",
            ai(&format!(
                r#"{{"aiParticipants":{{"items":[{AI_PARTICIPANT}],"omitted":0}}}}"#
            )),
        ),
        (
            "aiProjectsList",
            "aiProjects",
            r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["앱","lib"],"truncated":false}}"#
                .to_owned(),
        ),
        (
            "aiProjectsList",
            "aiProjects",
            r#"{"aiProjects":{"rootSet":true,"refused":"root_changed","names":[],"truncated":false}}"#
                .to_owned(),
        ),
    ]
}

#[test]
fn every_ai_command_matches_its_literal_json_and_is_a_read_or_a_change() {
    for (name, cmd) in ai_commands() {
        let doc = req_doc(&cmd);
        let parsed = decode_request(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.cmd.wire_name(), name);
        let frame = encode_request(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
        let expected = match name {
            "aiSettingsGet" | "aiModelCatalogGet" | "aiParticipantsList" | "aiProjectsList" => {
                Effect::Read
            }
            _ => Effect::Change,
        };
        assert_eq!(effect(&parsed.cmd), expected, "{name}");
        // Strict: an unknown key is refused.
        let body = cmd.find(":{").unwrap() + 2;
        let comma = if cmd[body..].starts_with('}') {
            ""
        } else {
            ","
        };
        let extra = format!(r#"{}"more":1{comma}{}"#, &cmd[..body], &cmd[body..]);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn every_ai_result_matches_its_literal_json() {
    for (_, name, ok) in ai_answers() {
        let doc = ok_doc(&ok);
        let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        match &parsed.result {
            CommandResult::Ok(r) => assert_eq!(r.wire_name(), name),
            other => panic!("{other:?}"),
        }
        let frame = encode_response(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
    }
}

#[test]
fn the_ai_results_answer_only_their_own_command() {
    for (command, cmd) in ai_commands().into_iter().chain(commands()) {
        let request = parse_request(&cmd);
        for (owner, name, ok) in ai_answers() {
            let reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            let fits = owner == command;
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                fits,
                "{command} {name}"
            );
        }
    }
    // A model review of another profile doesn't answer.
    let other = "exec-ffffffffffffffffffffffffffffffff";
    let (_, _, review) = ai_answers()
        .into_iter()
        .find(|(_, n, _)| *n == "execModelReview")
        .unwrap();
    let reply = decode_response(ok_doc(&review.replace(EXEC_ID, other)).as_bytes()).unwrap();
    let (_, set) = ai_commands()
        .into_iter()
        .find(|(n, _)| *n == "execProfileModelSet")
        .unwrap();
    let sent = SentRequest::of(&parse_request(&set));
    assert!(!sent.may_answer(reply.instance_id, &reply.result));
}

#[test]
fn the_ai_values_are_checked() {
    let bad_requests = [
        // `all` and capitals are no handles; no unknown kind.
        ai(
            r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":"all","adapterKind":"claude","icon":null,"expectedDigest":"<DIGEST>"}}"#,
        ),
        ai(
            r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":"Claude","adapterKind":"claude","icon":null,"expectedDigest":"<DIGEST>"}}"#,
        ),
        ai(
            r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":null,"adapterKind":"gpt","icon":null,"expectedDigest":"<DIGEST>"}}"#,
        ),
        // An icon is never a path.
        ai(
            r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":null,"adapterKind":"claude","icon":"D:\\x.png","expectedDigest":"<DIGEST>"}}"#,
        ),
        ai(
            r#"{"execProfileAgentSet":{"profileId":"<EXEC>","handle":null,"adapterKind":"claude","icon":"custom:abc","expectedDigest":"<DIGEST>"}}"#,
        ),
        // A preset that isn't one of the 24.
        ai(
            r#"{"aiAgentIconSet":{"profileId":"<EXEC>","source":{"preset":{"id":"preset:21"}},"expectedDigest":"<DIGEST>"}}"#,
        ),
        ai(
            r#"{"aiAgentIconSet":{"profileId":"<EXEC>","source":{"url":{"id":"preset:1"}},"expectedDigest":"<DIGEST>"}}"#,
        ),
        // Model names and templates.
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"a b","modelArgs":null,"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["a","b","c","d","{model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":[""],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"anywhere","model":null,"modelArgs":null,"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        // B4: a model is never an option or a step up; `{model}` is an option's value only.
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"-m","modelArgs":null,"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"a..b","modelArgs":null,"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["{model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["--model={model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["run","{model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["--","{model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":"m","modelArgs":["--model=x","{model}"],"mcp":{"on":false,"rw":false},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        // MCP: rw needs on; `mcp` is required, an object of exactly `on` and `rw`.
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":{"on":false,"rw":true},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":null,"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":{"on":true},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":{"on":true,"rw":false,"x":1},"expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        ai(
            r#"{"execProfileModelSet":{"profileId":"<EXEC>","cwdPolicy":"root","model":null,"modelArgs":null,"mcp":"rw","expectedDigest":"<DIGEST>","confirm":null}}"#,
        ),
        // `confirm` is required (null for the first send).
        r#"{"aiSettingsSet":{"rootPath":"D:\\ai","expectedRevision":0}}"#.to_owned(),
        r#"{"aiSettingsSet":{"rootPath":"","expectedRevision":0,"confirm":null}}"#.to_owned(),
        r#"{"aiModelCatalogGet":{"adapterKind":"Claude"}}"#.to_owned(),
    ];
    for cmd in bad_requests {
        assert!(decode_request(req_doc(&cmd).as_bytes()).is_err(), "{cmd}");
    }
    let bad_answers = [
        r#"{"aiRootRefused":{"reason":"rootForbidden","forbidden":null}}"#.to_owned(),
        r#"{"aiRootRefused":{"reason":"root_forbidden","forbidden":"elsewhere"}}"#.to_owned(),
        ai(r#"{"aiRootReview":{"rootPath":"D:\\ai","warnings":["unknown"],"runningLanes":0,"lanesEnd":true,"word":"루트 변경","review":"<REVIEW>"}}"#),
        // A project name is a name, never a path.
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["a/b"],"truncated":false}}"#.to_owned(),
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":[".."],"truncated":false}}"#.to_owned(),
        // B8: the project name rule (no space, no leading `-`, no `$`, no device name).
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["내 프로젝트"],"truncated":false}}"#.to_owned(),
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["-app"],"truncated":false}}"#.to_owned(),
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["a$b"],"truncated":false}}"#.to_owned(),
        r#"{"aiProjects":{"rootSet":true,"refused":null,"names":["con"],"truncated":false}}"#.to_owned(),
        ai(&format!(
            r#"{{"aiParticipants":{{"items":[{}],"omitted":0}}}}"#,
            AI_PARTICIPANT.replace(r#""state":"unknown""#, r#""state":"online""#)
        )),
        ai(&format!(
            r#"{{"aiParticipants":{{"items":[{}],"omitted":0}}}}"#,
            AI_PARTICIPANT.replace(r#""icon":"<ICON>""#, r#""icon":"C:\\Users\\me\\a.png""#)
        )),
        // The listed MCP permission follows the same rule (rw needs on) and is required.
        ai(&format!(
            r#"{{"aiParticipants":{{"items":[{}],"omitted":0}}}}"#,
            AI_PARTICIPANT.replace(r#""mcp":{"on":true,"rw":false}"#, r#""mcp":{"on":false,"rw":true}"#)
        )),
        ai(&format!(
            r#"{{"aiParticipants":{{"items":[{}],"omitted":0}}}}"#,
            AI_PARTICIPANT.replace(r#""mcp":{"on":true,"rw":false},"#, "")
        )),
    ];
    for ok in bad_answers {
        assert!(decode_response(ok_doc(&ok).as_bytes()).is_err(), "{ok}");
    }
    // The icon answer has no path: only the reference.
    let saved = ai(
        r#"{"configSaved":{"change":{"aiAgentIconSaved":{"profileId":"<EXEC>","icon":"<ICON>","absolutePath":"D:\\a.png"}},"save":"saved"}}"#,
    );
    assert!(decode_response(ok_doc(&saved).as_bytes()).is_err());
}

#[test]
fn the_preset_icons_are_24_valid_references() {
    assert_eq!(PRESET_ICON_IDS.len(), 24);
    let unique: std::collections::BTreeSet<_> = PRESET_ICON_IDS.iter().collect();
    assert_eq!(unique.len(), 24);
    for id in PRESET_ICON_IDS {
        assert!(PresetIconId::new(id).is_ok(), "{id}");
        assert!(AgentIconRef::new(id).is_ok(), "{id}");
    }
    for kind in AiAdapterKind::ALL {
        let id = format!("preset:{}", kind.as_str());
        assert!(PRESET_ICON_IDS.contains(&id.as_str()), "{id}");
    }
    assert_eq!(AI_ROOT_WORD, "루트 변경");
}

/// Every handle the Bridge keeps for itself (`all` and the sender labels) is refused, both as a
/// value and on the wire, exactly like `bridge_rooms::talk::AgentHandle`.
#[test]
fn the_reserved_agent_handles_are_refused() {
    for reserved in ["all", "owner", "schedule", "system", "bridge"] {
        assert!(AgentHandle::new(reserved).is_err(), "{reserved}");
        let cmd = ai(&format!(
            r#"{{"execProfileAgentSet":{{"profileId":"<EXEC>","handle":"{reserved}","adapterKind":"claude","icon":null,"expectedDigest":"<DIGEST>"}}}}"#
        ));
        assert!(decode_request(req_doc(&cmd).as_bytes()).is_err(), "{cmd}");
    }
    // Look-alikes are ordinary handles.
    for ok in ["owner2", "allx", "bridges", "system-a", "sched"] {
        assert!(AgentHandle::new(ok).is_ok(), "{ok}");
    }
}

#[test]
fn the_root_refusal_codes_are_the_daemon_codes() {
    let reasons: Vec<&str> = AiRootRefusal::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "root_not_absolute",
            "root_not_directory",
            "root_forbidden",
            "root_unsafe_owner",
            "root_unsafe_mode",
            "root_changed",
            "root_unavailable",
        ]
    );
    let forbidden: Vec<&str> = AiRootForbidden::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        forbidden,
        [
            "device",
            "network",
            "filesystem_root",
            "home",
            "contains_home",
            "data_dir",
            "install_dir",
            "system_dir",
            "link",
            "ai_cli_config",
        ]
    );
}

#[test]
fn what_each_refusal_of_an_ai_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = ai_commands().into_iter().find(|(n, _)| *n == name).unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    let changes = [
        "aiSettingsSet",
        "execProfileAgentSet",
        "execProfileModelSet",
        "aiAgentIconSet",
        "aiAgentIconClear",
    ];
    for name in changes {
        // A stale digest or revision, the lock, a failed write: nothing changed.
        for code in [
            "itemNotFound",
            "configLocked",
            "configNotSaved",
            "rateLimited",
            "shuttingDown",
        ] {
            assert!(not_run(name, code), "{name} {code}");
        }
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
        assert!(!not_run(name, "keyInUse"), "{name}");
    }
    // Each change's own checks.
    assert!(not_run("aiSettingsSet", "invalidSetting"));
    assert!(!not_run("aiSettingsSet", "invalidProfile"));
    assert!(not_run("execProfileAgentSet", "invalidProfile"));
    assert!(not_run("execProfileAgentSet", "alreadyExists"));
    assert!(!not_run("execProfileModelSet", "alreadyExists"));
    assert!(not_run("execProfileModelSet", "invalidProfile"));
    assert!(not_run("aiAgentIconSet", "invalidProfile"));
    assert!(not_run("aiAgentIconSet", "fileUnreadable"));
    assert!(not_run("aiAgentIconSet", "tooMany"));
    assert!(!not_run("aiAgentIconClear", "fileUnreadable"));
    assert!(!not_run("execProfileAgentSet", "fileUnreadable"));
    // The reads: refused only before they run.
    for name in [
        "aiSettingsGet",
        "aiModelCatalogGet",
        "aiParticipantsList",
        "aiProjectsList",
    ] {
        assert!(not_run(name, "rateLimited"), "{name}");
        assert!(!not_run(name, "itemNotFound"), "{name}");
        assert!(!not_run(name, "configLocked"), "{name}");
    }
}

// ------------------------------------------------------------------------------------------
// P3g2: CLI MCP registration, PC side (PROTOCOL §13.5).
// ------------------------------------------------------------------------------------------

const MCP_HASH: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const MCP_AFTER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const MCP_TOKEN: &str = "agt_ro_0123456789abcdefABCDEF";
const MCP_GUIDE: &str = r#"{"adapter":"claude","label":"UNVERIFIED: not checked against this CLI version; the Bridge runs nothing","steps":[{"title":"Add the entry","snippet":"claude mcp add --transport http agettalk http://127.0.0.1:47123/mcp\n(set AGETTALK_MCP_TOKEN first)"}]}"#;

/// `<EXEC>`, `<REVIEW>`, `<HASH>`, `<AFTER>`, `<GUIDE>`, `<TOKEN_VALUE>`.
fn mcp(template: &str) -> String {
    ai(template)
        .replace("<HASH>", MCP_HASH)
        .replace("<AFTER>", MCP_AFTER)
        .replace("<GUIDE>", MCP_GUIDE)
        .replace("<TOKEN_VALUE>", MCP_TOKEN)
}

/// One or more of each new command, by name.
fn mcp_commands() -> Vec<(&'static str, String)> {
    vec![
        ("mcpStatus", r#"{"mcpStatus":{}}"#.to_owned()),
        (
            "mcpFeatureSet",
            r#"{"mcpFeatureSet":{"feature":"mcp_server","on":true,"expectedRevision":0,"confirm":null}}"#.to_owned(),
        ),
        (
            "mcpFeatureSet",
            mcp(r#"{"mcpFeatureSet":{"feature":"cli_reg_auto_apply","on":true,"expectedRevision":4,"confirm":{"word":"기능 켜기","review":"<REVIEW>"}}}"#),
        ),
        (
            "mcpPortSet",
            r#"{"mcpPortSet":{"port":47200,"expectedRevision":2}}"#.to_owned(),
        ),
        (
            "cliVerifiedSet",
            r#"{"cliVerifiedSet":{"adapter":"claude","version":"1.0.50","expectedRevision":1,"confirm":null}}"#.to_owned(),
        ),
        (
            "cliVerifiedRemove",
            r#"{"cliVerifiedRemove":{"adapter":"codex","version":"0.46.0-rc.1","expectedRevision":2}}"#.to_owned(),
        ),
        ("mcpDetect", mcp(r#"{"mcpDetect":{"profileId":"<EXEC>"}}"#)),
        ("mcpPreview", mcp(r#"{"mcpPreview":{"profileId":"<EXEC>"}}"#)),
        (
            "mcpApply",
            mcp(r#"{"mcpApply":{"profileId":"<EXEC>","expectedBeforeHash":"<HASH>","confirm":{"word":"설정 파일 수정","review":"<REVIEW>"}}}"#),
        ),
        ("mcpRemove", mcp(r#"{"mcpRemove":{"profileId":"<EXEC>"}}"#)),
        (
            "mcpRestore",
            mcp(r#"{"mcpRestore":{"profileId":"<EXEC>","confirm":null}}"#),
        ),
        (
            "mcpStaticTokenIssue",
            mcp(r#"{"mcpStaticTokenIssue":{"profileId":"<EXEC>","confirm":null}}"#),
        ),
        (
            "mcpStaticTokenRevoke",
            mcp(r#"{"mcpStaticTokenRevoke":{"profileId":"<EXEC>"}}"#),
        ),
    ]
}

/// Every new success, with the commands that may get it.
fn mcp_answers() -> Vec<(&'static [&'static str], &'static str, String)> {
    let saved = |done: &str, body: &str| {
        format!(r#"{{"configSaved":{{"change":{{"{done}":{body}}},"save":"saved"}}}}"#)
    };
    vec![
        (
            &["mcpStatus"],
            "mcpStatus",
            mcp(
                r#"{"mcpStatus":{"features":[{"feature":"mcp_server","built":false,"ownerOn":false,"effective":false},{"feature":"cli_reg_auto_apply","built":false,"ownerOn":true,"effective":false}],"featuresRevision":4,"port":47123,"portSaved":false,"settingsRevision":0,"verified":[{"adapter":"claude","version":"1.0.50"}],"verifiedRevision":1,"agents":[{"profileId":"<EXEC>","name":"Claude","adapter":"claude","connection":"manual","detectedVersion":"1.0.50","verified":true,"staticToken":false,"laneRunning":false,"laneConfig":true,"targetFile":"~/.claude.json"}],"omitted":0}}"#,
            ),
        ),
        (
            &["mcpFeatureSet"],
            "mcpReview",
            mcp(
                r#"{"mcpReview":{"action":"featureOn","profileId":null,"detail":"cli_reg_auto_apply\nneeds: mcp_server","word":"기능 켜기","review":"<REVIEW>"}}"#,
            ),
        ),
        (
            &["mcpFeatureSet", "mcpStaticTokenIssue"],
            "mcpRefused",
            r#"{"mcpRefused":{"reason":"featureNotBuilt"}}"#.to_owned(),
        ),
        (
            &["mcpFeatureSet"],
            "configSaved",
            saved(
                "mcpFeatureSaved",
                r#"{"feature":"mcp_server","on":false,"revision":5}"#,
            ),
        ),
        (
            &["mcpPortSet"],
            "configSaved",
            saved("mcpPortSaved", r#"{"port":47200,"revision":3}"#),
        ),
        (
            &["cliVerifiedSet"],
            "mcpReview",
            mcp(
                r#"{"mcpReview":{"action":"cliVerified","profileId":null,"detail":"claude 1.0.50","word":"실제 확인 완료","review":"<REVIEW>"}}"#,
            ),
        ),
        (
            &["cliVerifiedSet"],
            "configSaved",
            saved(
                "cliVerifiedSaved",
                r#"{"adapter":"claude","version":"1.0.50","revision":2}"#,
            ),
        ),
        (
            &["cliVerifiedRemove"],
            "configSaved",
            saved(
                "cliVerifiedRemoved",
                r#"{"adapter":"codex","version":"0.46.0-rc.1","revision":3}"#,
            ),
        ),
        (
            &["mcpDetect"],
            "mcpDetected",
            mcp(
                r#"{"mcpDetected":{"profileId":"<EXEC>","adapter":"claude","version":"1.0.50","sources":["packageJson","folderName"],"compatKnown":false,"capabilitiesVerified":false,"verified":false,"autoApply":false,"reason":"notVerified"}}"#,
            ),
        ),
        (
            &["mcpDetect"],
            "mcpDetected",
            mcp(
                r#"{"mcpDetected":{"profileId":"<EXEC>","adapter":"codex","version":null,"sources":[],"compatKnown":false,"capabilitiesVerified":false,"verified":false,"autoApply":false,"reason":"versionUnknown"}}"#,
            ),
        ),
        (
            &["mcpPreview", "mcpApply"],
            "mcpPreview",
            mcp(
                r#"{"mcpPreview":{"profileId":"<EXEC>","adapter":"claude","targetFile":"~/.claude.json","connection":"none","plan":{"beforeHash":"<HASH>","afterHash":"<AFTER>","change":"added","diffText":"+ \"agettalk\": {\"type\": \"http\"}","word":"설정 파일 수정","review":"<REVIEW>"},"guide":<GUIDE>,"autoApply":false,"reason":"featureNotBuilt"}}"#,
            ),
        ),
        (
            &["mcpPreview", "mcpApply"],
            "mcpPreview",
            mcp(
                r#"{"mcpPreview":{"profileId":"<EXEC>","adapter":"claude","targetFile":"~/.claude.json","connection":"unknown","plan":null,"guide":<GUIDE>,"autoApply":false,"reason":"fileCorrupt"}}"#,
            ),
        ),
        (
            &["mcpApply", "mcpRemove", "mcpRestore"],
            "mcpManual",
            mcp(
                r#"{"mcpManual":{"profileId":"<EXEC>","adapter":"claude","reason":"laneRunning","written":false,"guide":<GUIDE>}}"#,
            ),
        ),
        (
            &["mcpApply"],
            "configSaved",
            saved(
                "mcpApplied",
                &mcp(
                    r#"{"profileId":"<EXEC>","adapter":"claude","changed":true,"afterHash":"<AFTER>","backup":"claude-1700000000000-0123456789ab"}"#,
                ),
            ),
        ),
        (
            &["mcpRemove"],
            "configSaved",
            saved(
                "mcpRemoved",
                &mcp(
                    r#"{"profileId":"<EXEC>","adapter":"claude","changed":false,"afterHash":"<HASH>","backup":null}"#,
                ),
            ),
        ),
        (
            &["mcpRestore"],
            "mcpReview",
            mcp(
                r#"{"mcpReview":{"action":"restore","profileId":"<EXEC>","detail":"changed since the Bridge wrote it","word":"설정 복원","review":"<REVIEW>"}}"#,
            ),
        ),
        (
            &["mcpRestore"],
            "configSaved",
            saved(
                "mcpRestored",
                &mcp(
                    r#"{"profileId":"<EXEC>","adapter":"claude","changed":true,"afterHash":"<HASH>","backup":"claude-1700000000001-abcdefabcdef"}"#,
                ),
            ),
        ),
        (
            &["mcpStaticTokenIssue"],
            "mcpReview",
            mcp(
                r#"{"mcpReview":{"action":"staticToken","profileId":"<EXEC>","detail":"read tools only","word":"읽기 토큰 발급","review":"<REVIEW>"}}"#,
            ),
        ),
        (
            &["mcpStaticTokenIssue"],
            "configSaved",
            saved(
                "mcpStaticTokenIssued",
                &mcp(r#"{"profileId":"<EXEC>","token":"<TOKEN_VALUE>"}"#),
            ),
        ),
        (
            &["mcpStaticTokenRevoke"],
            "configSaved",
            saved("mcpStaticTokenRevoked", &mcp(r#"{"profileId":"<EXEC>"}"#)),
        ),
    ]
}

#[test]
fn every_mcp_command_matches_its_literal_json_and_is_a_read_or_a_change() {
    for (name, cmd) in mcp_commands() {
        let doc = req_doc(&cmd);
        let parsed = decode_request(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.cmd.wire_name(), name);
        let frame = encode_request(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
        let expected = match name {
            "mcpStatus" | "mcpDetect" | "mcpPreview" => Effect::Read,
            _ => Effect::Change,
        };
        assert_eq!(effect(&parsed.cmd), expected, "{name}");
        // Strict: an unknown key is refused.
        let body = cmd.find(":{").unwrap() + 2;
        let comma = if cmd[body..].starts_with('}') {
            ""
        } else {
            ","
        };
        let extra = format!(r#"{}"more":1{comma}{}"#, &cmd[..body], &cmd[body..]);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn every_mcp_result_matches_its_literal_json() {
    for (_, name, ok) in mcp_answers() {
        let doc = ok_doc(&ok);
        let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        match &parsed.result {
            CommandResult::Ok(r) => assert_eq!(r.wire_name(), name),
            other => panic!("{other:?}"),
        }
        let frame = encode_response(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
    }
}

#[test]
fn the_mcp_results_answer_only_their_own_command() {
    for (command, cmd) in mcp_commands()
        .into_iter()
        .chain(ai_commands())
        .chain(commands())
    {
        let request = parse_request(&cmd);
        for (owners, name, ok) in mcp_answers() {
            let reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            let fits = owners.contains(&command);
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                fits,
                "{command} {name} {ok}"
            );
        }
    }
    // An answer about another profile never answers.
    let other = "exec-ffffffffffffffffffffffffffffffff";
    for (owners, name, ok) in mcp_answers() {
        if !ok.contains(EXEC_ID) || name == "mcpStatus" {
            continue;
        }
        let reply = decode_response(ok_doc(&ok.replace(EXEC_ID, other)).as_bytes()).unwrap();
        for (command, cmd) in mcp_commands() {
            if owners.contains(&command) {
                let sent = SentRequest::of(&parse_request(&cmd));
                assert!(
                    !sent.may_answer(reply.instance_id, &reply.result),
                    "{command} {name}"
                );
            }
        }
    }
}

#[test]
fn the_mcp_values_are_checked() {
    let bad_requests = [
        // No unknown feature, adapter or spelling.
        r#"{"mcpFeatureSet":{"feature":"mcpServer","on":true,"expectedRevision":0,"confirm":null}}"#.to_owned(),
        r#"{"mcpFeatureSet":{"feature":"mcp_server","on":true,"expectedRevision":0}}"#.to_owned(),
        r#"{"cliVerifiedSet":{"adapter":"generic","version":"1.0.0","expectedRevision":0,"confirm":null}}"#.to_owned(),
        // A version is text of `[0-9A-Za-z.+-]`, never a path or a command.
        r#"{"cliVerifiedSet":{"adapter":"claude","version":"1.0; rm","expectedRevision":0,"confirm":null}}"#.to_owned(),
        r#"{"cliVerifiedSet":{"adapter":"claude","version":"","expectedRevision":0,"confirm":null}}"#.to_owned(),
        r#"{"cliVerifiedRemove":{"adapter":"claude","version":"../x","expectedRevision":0}}"#.to_owned(),
        // A port is a number up to 65535.
        r#"{"mcpPortSet":{"port":70000,"expectedRevision":0}}"#.to_owned(),
        r#"{"mcpPortSet":{"port":"47123","expectedRevision":0}}"#.to_owned(),
        // The hash is a full SHA-256; `confirm` is required (null for the first send).
        mcp(r#"{"mcpApply":{"profileId":"<EXEC>","expectedBeforeHash":"sha256:12","confirm":null}}"#),
        mcp(r#"{"mcpApply":{"profileId":"<EXEC>","expectedBeforeHash":"<HASH>"}}"#),
        mcp(r#"{"mcpRestore":{"profileId":"<EXEC>"}}"#),
        // Profile IDs as everywhere.
        r#"{"mcpDetect":{"profileId":"claude"}}"#.to_owned(),
        // There is no command that runs a binary or takes a path.
        mcp(r#"{"mcpDetect":{"profileId":"<EXEC>","path":"D:\\x.exe"}}"#),
        r#"{"mcpRun":{}}"#.to_owned(),
    ];
    for cmd in bad_requests {
        assert!(decode_request(req_doc(&cmd).as_bytes()).is_err(), "{cmd}");
    }
    let bad_answers = [
        r#"{"mcpRefused":{"reason":"featureMissing"}}"#.to_owned(),
        // A backup name has no path and no secret.
        mcp(
            r#"{"configSaved":{"change":{"mcpApplied":{"profileId":"<EXEC>","adapter":"claude","changed":true,"afterHash":"<AFTER>","backup":"..\\claude.json"}},"save":"saved"}}"#,
        ),
        mcp(
            r#"{"configSaved":{"change":{"mcpApplied":{"profileId":"<EXEC>","adapter":"claude","changed":true,"afterHash":"<AFTER>","backup":"claude-1-0123456789AB"}},"save":"saved"}}"#,
        ),
        // A token is not empty and has no other characters.
        mcp(
            r#"{"configSaved":{"change":{"mcpStaticTokenIssued":{"profileId":"<EXEC>","token":"short"}},"save":"saved"}}"#,
        ),
        mcp(
            r#"{"configSaved":{"change":{"mcpStaticTokenIssued":{"profileId":"<EXEC>","token":"agt ro 0123456789abcdef"}},"save":"saved"}}"#,
        ),
        // Display text: no control character but a line break; at most 4 KiB.
        mcp(
            r#"{"mcpReview":{"action":"restore","profileId":"<EXEC>","detail":"a\u0007b","word":"설정 복원","review":"<REVIEW>"}}"#,
        ),
        mcp(&format!(
            r#"{{"mcpReview":{{"action":"restore","profileId":"<EXEC>","detail":"{}","word":"설정 복원","review":"<REVIEW>"}}}}"#,
            "a".repeat(MCP_TEXT_MAX + 1)
        )),
        // A connection or a reason that is not listed.
        mcp(
            r#"{"mcpManual":{"profileId":"<EXEC>","adapter":"claude","reason":"other","written":false,"guide":<GUIDE>}}"#,
        ),
        mcp(
            r#"{"mcpPreview":{"profileId":"<EXEC>","adapter":"claude","targetFile":"~/.claude.json","connection":"maybe","plan":null,"guide":<GUIDE>,"autoApply":false,"reason":null}}"#,
        ),
        // A guide has at most 4 steps.
        mcp(&format!(
            r#"{{"mcpManual":{{"profileId":"<EXEC>","adapter":"claude","reason":"manualOnly","written":false,"guide":{{"adapter":"claude","label":"UNVERIFIED","steps":[{s},{s},{s},{s},{s}]}}}}}}"#,
            s = r#"{"title":"t","snippet":"s"}"#
        )),
    ];
    for ok in bad_answers {
        assert!(decode_response(ok_doc(&ok).as_bytes()).is_err(), "{ok}");
    }
    let words = [
        MCP_FEATURE_WORD,
        CLI_VERIFIED_WORD,
        MCP_APPLY_WORD,
        MCP_RESTORE_WORD,
        MCP_STATIC_TOKEN_WORD,
    ];
    assert_eq!(
        words,
        [
            "기능 켜기",
            "실제 확인 완료",
            "설정 파일 수정",
            "설정 복원",
            "읽기 토큰 발급"
        ]
    );
    for word in words {
        assert!(ConfirmText::new(word).is_ok(), "{word}");
    }
    assert_eq!(MCP_DEFAULT_PORT, 47123);
}

#[test]
fn the_mcp_wire_names_are_the_daemon_names() {
    let features: Vec<&str> = McpFeature::ALL.iter().map(|f| f.as_str()).collect();
    assert_eq!(
        features,
        [
            "mcp_server",
            "mcp_read",
            "mcp_post",
            "delegation_read",
            "mcp_schedule_draft",
            "scheduler",
            "scheduler_monitor",
            "mcp_approval_request",
            "standing_approvals",
            "cli_reg_auto_apply",
            "mcp_browser",
            "browser_credentials",
            "browser_live_view",
            "browser_remote_control",
            "mcp_desktop",
            "desktop_live_view",
            "phone_attach",
        ]
    );
    assert!(McpFeature::ALL.len() <= MCP_FEATURES_MAX);
    let adapters: Vec<&str> = McpAdapter::ALL.iter().map(|a| a.as_str()).collect();
    assert_eq!(adapters, ["claude", "codex", "gemini"]);
    let reasons: Vec<&str> = McpReason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "featureNotBuilt",
            "featureOff",
            "profileNotApproved",
            "profileChanged",
            "versionUnknown",
            "notVerified",
            "laneRunning",
            "changedSinceReview",
            "backupFailed",
            "fileRefused",
            "fileCorrupt",
            "unsupported",
            "collision",
            "manualOnly",
            "notOwned",
            "nothingRecorded",
            "verifyFailed",
            "laneConfig",
        ]
    );
}

/// The token is shown once, in the answer's JSON; never in `Debug` (logs, panics).
#[test]
fn the_static_token_is_never_in_debug() {
    let (_, _, issued) = mcp_answers()
        .into_iter()
        .find(|(_, n, ok)| *n == "configSaved" && ok.contains("mcpStaticTokenIssued"))
        .unwrap();
    let reply = decode_response(ok_doc(&issued).as_bytes()).unwrap();
    let shown = format!("{reply:?} {:?}", reply.result);
    assert!(!shown.contains(MCP_TOKEN), "{shown}");
    assert!(!shown.contains("0123456789abcdefABCDEF"), "{shown}");
    // `OkResult`'s own `Debug` names only the answer; the token's `Debug` is redacted wherever
    // the answer's parts are printed.
    let CommandResult::Ok(OkResult::ConfigSaved(saved)) = &reply.result else {
        panic!("{shown}");
    };
    let inner = format!("{saved:?}");
    assert!(inner.contains("mcpStaticTokenIssued") || inner.contains("McpStaticTokenIssued"));
    assert!(!inner.contains(MCP_TOKEN), "{inner}");
    assert!(!inner.contains("0123456789abcdefABCDEF"), "{inner}");
    assert!(inner.contains("McpStaticToken(<redacted>)"), "{inner}");
    let token = McpStaticToken::new(MCP_TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "McpStaticToken(<redacted>)");
    assert_eq!(token.expose(), MCP_TOKEN);
    // It is still sent: once, to the PC.
    let frame = encode_response(&reply).unwrap();
    assert!(
        std::str::from_utf8(frame.as_bytes())
            .unwrap()
            .contains(MCP_TOKEN)
    );
}

#[test]
fn what_each_refusal_of_an_mcp_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = mcp_commands()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    let changes = [
        "mcpFeatureSet",
        "mcpPortSet",
        "cliVerifiedSet",
        "cliVerifiedRemove",
        "mcpApply",
        "mcpRemove",
        "mcpRestore",
        "mcpStaticTokenIssue",
        "mcpStaticTokenRevoke",
    ];
    for name in changes {
        // A stale revision or a missing profile, a failed write: nothing changed.
        for code in [
            "itemNotFound",
            "configNotSaved",
            "rateLimited",
            "shuttingDown",
        ] {
            assert!(not_run(name, code), "{name} {code}");
        }
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
        // A file problem is an `mcpManual` answer, never an error code.
        for code in [
            "fileUnreadable",
            "keyInUse",
            "roomRunning",
            "invalidProfile",
        ] {
            assert!(!not_run(name, code), "{name} {code}");
        }
    }
    // The lock refuses what widens, never what narrows or undoes.
    for name in [
        "mcpFeatureSet",
        "mcpPortSet",
        "cliVerifiedSet",
        "mcpApply",
        "mcpStaticTokenIssue",
    ] {
        assert!(not_run(name, "configLocked"), "{name}");
    }
    for name in [
        "cliVerifiedRemove",
        "mcpRemove",
        "mcpRestore",
        "mcpStaticTokenRevoke",
    ] {
        assert!(!not_run(name, "configLocked"), "{name}");
    }
    assert!(not_run("mcpPortSet", "invalidSetting"));
    assert!(not_run("cliVerifiedSet", "invalidSetting"));
    assert!(!not_run("mcpApply", "invalidSetting"));
    assert!(not_run("cliVerifiedSet", "alreadyExists"));
    assert!(not_run("mcpStaticTokenIssue", "alreadyExists"));
    assert!(not_run("cliVerifiedSet", "tooMany"));
    assert!(!not_run("mcpApply", "alreadyExists"));
    // The reads: refused only before they run.
    for name in ["mcpStatus", "mcpDetect", "mcpPreview"] {
        assert!(not_run(name, "rateLimited"), "{name}");
        assert!(!not_run(name, "itemNotFound"), "{name}");
        assert!(!not_run(name, "configLocked"), "{name}");
    }
}

// ------------------------------------------------------------------ PC schedules (P4e)
//
// The wire types (`proto.rs`, last section) and, since the daemon slice, the commands
// `scheduleList`, `schedulePause`, `scheduleResume`, `scheduleDelete` and their results. Each is
// checked against exact text, and every strict object of every document refuses every mutation.

const SCHED_LIST: &str = r#"{"schedules":[{"scheduleId":"sch-0123456789abcdef0123456789abcdef","profileId":"exec-0123456789abcdef0123456789abcdef","agentName":"Codex","handle":"codex","project":"app","ruleText":"매일 03:00 (Asia/Seoul)","tz":"Asia/Seoul","nextRun":"2025-01-02(목) 03:00 Asia/Seoul","state":"active","reason":null,"firedCount":2,"lastRun":{"state":"done","dueAt":1735754400,"reason":"succeeded"}},{"scheduleId":"sch-0123456789abcdef0123456789abcdef-t0badc0de","profileId":"exec-0123456789abcdef0123456789abcdef","agentName":"Codex","handle":null,"project":"app","ruleText":"매주 월 09:00 (Asia/Seoul)","tz":"Asia/Seoul","nextRun":null,"state":"needs_reapproval","reason":"profile_changed","firedCount":0,"lastRun":null}],"schedulerOn":false,"omitted":1}"#;
const SCHED_REF: &str = r#"{"scheduleId":"sch-0123456789abcdef0123456789abcdef"}"#;
const SCHED_CHANGED: &str =
    r#"{"scheduleId":"sch-0123456789abcdef0123456789abcdef","state":"paused"}"#;
const SCHED_REFUSED: &str =
    r#"{"scheduleId":"sch-0123456789abcdef0123456789abcdef","reason":"needsReapproval"}"#;

fn sched_exact<T: serde::de::DeserializeOwned + serde::Serialize>(doc: &str) -> T {
    let v: T = serde_json::from_str(doc).unwrap_or_else(|e| panic!("{e}: {doc}"));
    assert_eq!(serde_json::to_string(&v).unwrap(), doc, "exact text");
    v
}

fn sched_strict<T: serde::de::DeserializeOwned>(doc: &str) -> usize {
    let mut n = 0;
    for m in mutations(doc) {
        assert_ne!(m.doc, doc, "{}", m.label);
        assert!(
            serde_json::from_str::<T>(&m.doc).is_err(),
            "accepted {}\n  to {}",
            m.label,
            m.doc
        );
        n += 1;
    }
    n
}

#[test]
fn schedule_admin_types_are_exact_and_strict() {
    let list: ScheduleListView = sched_exact(SCHED_LIST);
    assert_eq!(list.schedules.as_slice().len(), 2);
    assert!(!list.scheduler_on);
    let first = &list.schedules.as_slice()[0];
    assert_eq!(first.state, ScheduleState::Active);
    assert_eq!(
        first.last_run.as_ref().map(|r| r.state),
        Some(ScheduleRunState::Done)
    );
    assert_eq!(
        list.schedules.as_slice()[1].state,
        ScheduleState::NeedsReapproval
    );
    let r: ScheduleRef = sched_exact(SCHED_REF);
    assert_eq!(
        r.schedule_id.as_str(),
        "sch-0123456789abcdef0123456789abcdef"
    );
    let c: ScheduleChanged = sched_exact(SCHED_CHANGED);
    assert_eq!(c.state, ScheduleState::Paused);
    let f: ScheduleRefusedView = sched_exact(SCHED_REFUSED);
    assert_eq!(f.reason, ScheduleRefusal::NeedsReapproval);
    let mut n = sched_strict::<ScheduleListView>(SCHED_LIST);
    n += sched_strict::<ScheduleRef>(SCHED_REF);
    n += sched_strict::<ScheduleChanged>(SCHED_CHANGED);
    n += sched_strict::<ScheduleRefusedView>(SCHED_REFUSED);
    assert!(n > 100, "only {n} mutations");
}

#[test]
fn schedule_admin_values_are_checked() {
    for good in ["sch-0", "sch-0123456789abcdef0123456789abcdef-t0badc0de"] {
        assert!(ScheduleId::new(good).is_ok(), "{good}");
    }
    let long = format!("sch-{}", "a".repeat(61));
    for bad in [
        "",
        "sch-",
        "SCH-01",
        "sch-AB",
        "sch-0/1",
        "task-01",
        long.as_str(),
    ] {
        assert!(ScheduleId::new(bad).is_err(), "{bad}");
    }
    assert!(ScheduleLine::new("").is_err());
    assert!(ScheduleLine::new("a\nb").is_err());
    assert!(ScheduleLine::new("x".repeat(257)).is_err());
    // Unknown enum values are refused (no fallback on these reads).
    for (bad, what) in [
        (SCHED_CHANGED.replace("paused", "sleeping"), "state"),
        (SCHED_REFUSED.replace("needsReapproval", "other"), "reason"),
        (
            SCHED_LIST.replace(r#""state":"done""#, r#""state":"ok""#),
            "run state",
        ),
    ] {
        assert!(
            serde_json::from_str::<ScheduleListView>(&bad).is_err()
                && serde_json::from_str::<ScheduleChanged>(&bad).is_err()
                && serde_json::from_str::<ScheduleRefusedView>(&bad).is_err(),
            "{what}"
        );
    }
    // More than the maximum is refused.
    let one = r#"{"scheduleId":"sch-1","profileId":"exec-0123456789abcdef0123456789abcdef","agentName":"A","handle":null,"project":"p","ruleText":"r","tz":"UTC","nextRun":null,"state":"paused","reason":null,"firedCount":0,"lastRun":null}"#;
    let many = vec![one; SCHEDULES_MAX + 1].join(",");
    let doc = format!(r#"{{"schedules":[{many}],"schedulerOn":true,"omitted":0}}"#);
    assert!(serde_json::from_str::<ScheduleListView>(&doc).is_err());
    assert_eq!(SCHEDULE_DELETE_WORD, "예약 삭제");
    for s in ScheduleState::ALL {
        assert!(!s.as_str().is_empty());
    }
}

/// One of each schedule command, by name.
fn sched_commands() -> Vec<(&'static str, String)> {
    vec![
        ("scheduleList", r#"{"scheduleList":{}}"#.to_owned()),
        (
            "schedulePause",
            format!(r#"{{"schedulePause":{SCHED_REF}}}"#),
        ),
        (
            "scheduleResume",
            format!(r#"{{"scheduleResume":{SCHED_REF}}}"#),
        ),
        (
            "scheduleDelete",
            format!(r#"{{"scheduleDelete":{SCHED_REF}}}"#),
        ),
    ]
}

/// Every schedule success, with the commands that may get it.
fn sched_answers() -> Vec<(&'static [&'static str], &'static str, String)> {
    let saved = |done: &str, state: &str| {
        format!(
            r#"{{"configSaved":{{"change":{{"{done}":{}}},"save":"saved"}}}}"#,
            SCHED_CHANGED.replace("paused", state)
        )
    };
    vec![
        (
            &["scheduleList"],
            "scheduleList",
            format!(r#"{{"scheduleList":{SCHED_LIST}}}"#),
        ),
        (
            &["schedulePause"],
            "configSaved",
            saved("schedulePaused", "paused"),
        ),
        (
            &["scheduleResume"],
            "configSaved",
            saved("scheduleResumed", "active"),
        ),
        (
            &["scheduleDelete"],
            "configSaved",
            saved("scheduleDeleted", "ended"),
        ),
        (
            &["schedulePause", "scheduleResume", "scheduleDelete"],
            "scheduleRefused",
            format!(r#"{{"scheduleRefused":{SCHED_REFUSED}}}"#),
        ),
    ]
}

#[test]
fn every_schedule_command_matches_its_literal_json_and_is_a_read_or_a_change() {
    for (name, cmd) in sched_commands() {
        let doc = req_doc(&cmd);
        let parsed = decode_request(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.cmd.wire_name(), name);
        let frame = encode_request(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
        let expected = if name == "scheduleList" {
            Effect::Read
        } else {
            Effect::Change
        };
        assert_eq!(effect(&parsed.cmd), expected, "{name}");
        // Strict: an unknown key is refused (no instruction, no signature, no approval).
        let body = cmd.find(":{").unwrap() + 2;
        let comma = if cmd[body..].starts_with('}') {
            ""
        } else {
            ","
        };
        for key in ["more", "instruction", "approve", "signature"] {
            let extra = format!(r#"{}"{key}":1{comma}{}"#, &cmd[..body], &cmd[body..]);
            assert!(
                decode_request(req_doc(&extra).as_bytes()).is_err(),
                "{extra}"
            );
        }
    }
    // There is no approve command on the PC.
    let approve = format!(r#"{{"scheduleApprove":{SCHED_REF}}}"#);
    assert!(decode_request(req_doc(&approve).as_bytes()).is_err());
}

#[test]
fn every_schedule_result_matches_its_literal_json() {
    for (_, name, ok) in sched_answers() {
        let doc = ok_doc(&ok);
        let parsed = decode_response(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        match &parsed.result {
            CommandResult::Ok(r) => assert_eq!(r.wire_name(), name),
            other => panic!("{other:?}"),
        }
        let frame = encode_response(&parsed).unwrap();
        assert_eq!(
            std::str::from_utf8(frame.as_bytes()).unwrap(),
            doc,
            "{name}"
        );
    }
}

#[test]
fn the_schedule_results_answer_only_their_own_command() {
    for (command, cmd) in sched_commands()
        .into_iter()
        .chain(mcp_commands())
        .chain(ai_commands())
        .chain(commands())
    {
        let request = parse_request(&cmd);
        for (owners, name, ok) in sched_answers() {
            let reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
            let sent = SentRequest::of(&request);
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                owners.contains(&command),
                "{command} {name} {ok}"
            );
        }
    }
    // An answer about another schedule never answers.
    let other = "sch-ffffffffffffffffffffffffffffffff";
    for (owners, name, ok) in sched_answers() {
        if name == "scheduleList" {
            continue;
        }
        let ok = ok.replace("sch-0123456789abcdef0123456789abcdef", other);
        let reply = decode_response(ok_doc(&ok).as_bytes()).unwrap();
        for (command, cmd) in sched_commands() {
            if owners.contains(&command) {
                let sent = SentRequest::of(&parse_request(&cmd));
                assert!(
                    !sent.may_answer(reply.instance_id, &reply.result),
                    "{command} {name}"
                );
            }
        }
    }
}

#[test]
fn what_each_refusal_of_a_schedule_command_means() {
    let judge = |name: &str, code: &str| {
        let (_, cmd) = sched_commands()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap();
        let request = parse_request(&cmd);
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    for name in ["schedulePause", "scheduleResume", "scheduleDelete"] {
        // An unknown id or a failed write: nothing changed.
        for code in [
            "itemNotFound",
            "configNotSaved",
            "rateLimited",
            "shuttingDown",
        ] {
            assert!(not_run(name, code), "{name} {code}");
        }
        assert!(
            matches!(
                judge(name, "configSaveUnknown"),
                Attempt::Unconfirmed(AttemptProblem::Refusal(_))
            ),
            "{name}"
        );
    }
    // The lock refuses only resume (it widens); pause and delete only narrow.
    assert!(not_run("scheduleResume", "configLocked"));
    assert!(!not_run("schedulePause", "configLocked"));
    assert!(!not_run("scheduleDelete", "configLocked"));
    // The read: refused only before it runs.
    assert!(not_run("scheduleList", "rateLimited"));
    assert!(!not_run("scheduleList", "itemNotFound"));
    assert!(!not_run("scheduleList", "configLocked"));
}

// ---- The agent browser's saved logins (step 5) -----------------------------------------------

const SITE_ID: &str = "site-0123456789abcdef0123456789abcdef";

fn browser_commands() -> Vec<(&'static str, String)> {
    let body = r#""label":"Bank","origins":["https://bank.example","https://*.login.example"],"allowedAgents":["exec-0123456789abcdef0123456789abcdef"],"headed":false,"alsoAllowOrigins":[],"tosChecked":true"#;
    vec![
        ("browserSiteList", r#"{"browserSiteList":{}}"#.to_owned()),
        (
            "browserSiteAdd",
            format!(r#"{{"browserSiteAdd":{{{body},"username":"u-MARK","password":"p-MARK"}}}}"#),
        ),
        (
            "browserSiteEdit",
            format!(
                r#"{{"browserSiteEdit":{{"siteId":"{SITE_ID}","expectedRevision":2,{body},"username":null,"password":"p-MARK"}}}}"#
            ),
        ),
        (
            "browserSiteRemove",
            format!(r#"{{"browserSiteRemove":{{"siteId":"{SITE_ID}"}}}}"#),
        ),
        (
            "browserApprovalRevoke",
            r#"{"browserApprovalRevoke":{"approvalId":"bap-1"}}"#.to_owned(),
        ),
    ]
}

#[test]
fn browser_site_commands_decode_strictly_and_never_show_a_value() {
    for (name, cmd) in browser_commands() {
        let doc = req_doc(&cmd);
        let parsed = decode_request(doc.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(parsed.cmd.wire_name(), name);
        assert!(!format!("{parsed:?}").contains("MARK"), "{name}");
        let expected = if name == "browserSiteList" {
            Effect::Read
        } else {
            Effect::Change
        };
        assert_eq!(effect(&parsed.cmd), expected, "{name}");
        let body = cmd.find(":{").unwrap() + 2;
        let comma = if cmd[body..].starts_with('}') { "" } else { "," };
        for key in ["httpAllowed", "value", "deviceId"] {
            let extra = format!(r#"{}"{key}":1{comma}{}"#, &cmd[..body], &cmd[body..]);
            assert!(decode_request(req_doc(&extra).as_bytes()).is_err(), "{extra}");
        }
    }
    let judge = |name: &str, code: &str| {
        let (_, cmd) = browser_commands().into_iter().find(|(n, _)| *n == name).unwrap();
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&parse_request(&cmd)), reply)
    };
    let not_run = |name: &str, code: &str| matches!(judge(name, code), Attempt::NotRun(_));
    // The lock refuses adding and editing (they widen), not removing or revoking.
    assert!(not_run("browserSiteAdd", "configLocked"));
    assert!(not_run("browserSiteEdit", "configLocked"));
    assert!(!not_run("browserSiteRemove", "configLocked"));
    assert!(!not_run("browserApprovalRevoke", "configLocked"));
    assert!(not_run("browserSiteAdd", "invalidSetting"));
    assert!(not_run("browserSiteEdit", "itemNotFound"));
    // Answers: only their own command.
    let saved = |done: &str, v: &str| {
        format!(r#"{{"configSaved":{{"change":{{"{done}":{v}}},"save":"saved"}}}}"#)
    };
    let changed = format!(r#"{{"siteId":"{SITE_ID}","revision":3}}"#);
    let answers = [
        ("browserSiteAdd", saved("browserSiteAdded", &changed)),
        ("browserSiteEdit", saved("browserSiteEdited", &changed)),
        (
            "browserSiteRemove",
            saved("browserSiteRemoved", &format!(r#"{{"siteId":"{SITE_ID}"}}"#)),
        ),
        (
            "browserApprovalRevoke",
            saved("browserApprovalRevoked", r#"{"approvalId":"bap-1"}"#),
        ),
        (
            "browserSiteList",
            r#"{"browserSiteList":{"sites":[],"approvals":[],"credentialsOn":false}}"#.to_owned(),
        ),
    ];
    for (command, cmd) in browser_commands().into_iter().chain(commands()) {
        let sent = SentRequest::of(&parse_request(&cmd));
        for (owner, ok) in &answers {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            assert_eq!(sent.may_answer(reply.instance_id, &reply.result), *owner == command, "{command} {owner}");
        }
    }
}

/// B4: a user name or password of one or two characters is refused at entry (it would be masked
/// wherever those characters appear); empty means none.
#[test]
fn a_site_secret_has_three_characters_at_least() {
    use bridge_admin::proto::{SITE_SECRET_MIN_CHARS, SiteSecret};
    use zeroize::Zeroizing;
    let new = |s: &str| SiteSecret::new(Zeroizing::new(s.to_owned()));
    assert_eq!(SITE_SECRET_MIN_CHARS, 3);
    assert!(new("").is_ok_and(|s| s.is_empty()));
    for short in ["a", "ab", "éé"] {
        assert!(new(short).is_err(), "{short}");
    }
    for ok in ["abc", "ééé", "pässwörd"] {
        assert!(new(ok).is_ok(), "{ok}");
    }
}

// ------------------------------------------------------------------------------------------
// The agent desktop VM's idle time (design `agent-desktop-vm.md` §7).
// ------------------------------------------------------------------------------------------

fn desktop_vm_commands() -> Vec<(&'static str, String)> {
    vec![
        ("desktopVmGet", r#"{"desktopVmGet":{}}"#.to_owned()),
        (
            "desktopVmSet",
            r#"{"desktopVmSet":{"idleOffMinutes":30}}"#.to_owned(),
        ),
    ]
}

#[test]
fn the_desktop_vm_commands_decode_and_only_offered_times_pass() {
    for (name, cmd) in desktop_vm_commands() {
        let req = parse_request(&cmd);
        let expected = match name {
            "desktopVmGet" => Effect::Read,
            _ => Effect::Change,
        };
        assert_eq!(effect(&req.cmd), expected, "{name}");
        let extra = cmd.replacen("}}", r#","more":1}}"#, 1);
        assert!(
            decode_request(req_doc(&extra).as_bytes()).is_err(),
            "{extra}"
        );
    }
    for ok in ["15", "30", "60", "120", "null"] {
        let doc = req_doc(&format!(r#"{{"desktopVmSet":{{"idleOffMinutes":{ok}}}}}"#));
        assert!(decode_request(doc.as_bytes()).is_ok(), "{ok}");
    }
    for bad in ["0", "1", "45", "121", "1440", "\"30\""] {
        let doc = req_doc(&format!(r#"{{"desktopVmSet":{{"idleOffMinutes":{bad}}}}}"#));
        assert!(decode_request(doc.as_bytes()).is_err(), "{bad}");
    }
    // The field is required (null is "never", not "left out").
    assert!(decode_request(req_doc(r#"{"desktopVmSet":{}}"#).as_bytes()).is_err());
}

#[test]
fn the_desktop_vm_results_answer_only_their_own_command() {
    let answers = [
        (
            "desktopVmGet",
            r#"{"desktopVm":{"idleOffMinutes":null}}"#.to_owned(),
        ),
        (
            "desktopVmSet",
            r#"{"configSaved":{"change":{"desktopVmSaved":{"idleOffMinutes":30}},"save":"saved"}}"#
                .to_owned(),
        ),
    ];
    for (command, cmd) in desktop_vm_commands().into_iter().chain(commands()) {
        let sent = SentRequest::of(&parse_request(&cmd));
        for (owner, ok) in &answers {
            let reply = decode_response(ok_doc(ok).as_bytes()).unwrap();
            assert_eq!(
                sent.may_answer(reply.instance_id, &reply.result),
                *owner == command,
                "{command} {owner}"
            );
        }
    }
    // A save of another time than the one sent does not answer it.
    let sent = SentRequest::of(&parse_request(r#"{"desktopVmSet":{"idleOffMinutes":15}}"#));
    let other = decode_response(ok_doc(&answers[1].1).as_bytes()).unwrap();
    assert!(!sent.may_answer(other.instance_id, &other.result));
}

#[test]
fn what_each_refusal_of_a_desktop_vm_change_means() {
    let request = parse_request(&desktop_vm_commands()[1].1);
    let judge = |code: &str| {
        let reply = decode_response(error_doc(code).as_bytes()).unwrap();
        judge_reply(SentRequest::of(&request), reply)
    };
    assert!(matches!(judge("invalidSetting"), Attempt::NotRun(_)));
    assert!(matches!(judge("configNotSaved"), Attempt::NotRun(_)));
    assert!(matches!(
        judge("configSaveUnknown"),
        Attempt::Unconfirmed(AttemptProblem::Refusal(_))
    ));
    // It changes no access: the emergency lock does not refuse it.
    assert!(!matches!(judge("configLocked"), Attempt::NotRun(_)));
    assert!(matches!(judge("rateLimited"), Attempt::NotRun(_)));
}
