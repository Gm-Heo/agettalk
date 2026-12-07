/// Envelope `type` 값. PROTOCOL.md §3.1 / §3.2 / §10.2 / §10.5.
abstract final class MessageTypes {
  // 클라이언트 → 서버 (§3.1)
  static const String syncRequest = 'sync.request';
  static const String roomList = 'room.list';
  static const String roomCreate = 'room.create';
  static const String messageSend = 'message.send';
  static const String leaseAcquire = 'lease.acquire';
  static const String leaseRelease = 'lease.release';
  static const String approvalResponse = 'approval.response';
  static const String interactionInput = 'interaction.input';
  static const String controlChallengeRequest = 'control.challenge.request';
  static const String controlSigned = 'control.signed';

  // 클라이언트 → 서버, SSH·DB 방 (§10.2). `room.create` 는 위에 있다.
  static const String roomDelete = 'room.delete';
  static const String roomAttach = 'room.attach';
  static const String roomDisconnect = 'room.disconnect';
  static const String roomConnect = 'room.connect';
  static const String secretSubmit = 'secret.submit';
  static const String inputSubmit = 'input.submit';
  static const String approvalSign = 'approval.sign';
  static const String commandCancel = 'command.cancel';
  static const String logStop = 'log.stop';
  static const String sessionKeepalive = 'session.keepalive';
  static const String approvalKeyEnroll = 'approvalKey.enroll';
  static const String profileList = 'profile.list';

  // 서버 → 클라이언트 (§3.2)
  static const String messageOutput = 'message.output';
  static const String roomState = 'room.state';
  static const String approvalRequest = 'approval.request';
  static const String approvalResolved = 'approval.resolved';
  static const String interactionDetected = 'interaction.detected';
  static const String sessionEnded = 'session.ended';
  static const String error = 'error';
  static const String syncSnapshot = 'sync.snapshot';
  static const String syncComplete = 'sync.complete';
  // 서버 → 클라이언트 (§3.2 구현 추가)
  static const String hello = 'hello';
  static const String roomListResult = 'room.list.result';

  // 서버 → 클라이언트, SSH·DB 방 (§10.5). `room.state`·`session.ended` 는 위에 있다.
  static const String connectionState = 'connection.state';
  static const String hostkeyPending = 'hostkey.pending';
  static const String secretRequest = 'secret.request';
  static const String sessionExpiring = 'session.expiring';
  static const String cwdUpdated = 'cwd.updated';
  static const String commandPrepared = 'command.prepared';
  static const String approvalChallenge = 'approval.challenge';
  static const String commandState = 'command.state';
  static const String outputChunk = 'output.chunk';
  static const String logBatch = 'log.batch';
  static const String streamGap = 'stream.gap';
  static const String logState = 'log.state';
  static const String resultTruncated = 'result.truncated';
  static const String sftpList = 'sftp.list';
  static const String dbResultSchema = 'db.result.schema';
  static const String dbResultRows = 'db.result.rows';
  static const String dbResultDone = 'db.result.done';
  static const String queryUnsupported = 'query.unsupported';
  static const String approvalKeyPending = 'approvalKey.pending';
  static const String roomDeleted = 'room.deleted';
  static const String profileListResult = 'profile.list.result';

  // 클라이언트 → 서버, AI 방 (§11.3). `room.create`·`message.send`·`lease.*`·
  // `approval.response`·`approval.sign`·`interaction.input`·`sync.request` 는 위에 있다.
  static const String roomReady = 'room.ready';
  static const String roomStart = 'room.start';
  static const String roomStop = 'room.stop';
  static const String messageKey = 'message.key';
  static const String roomResize = 'room.resize';
  static const String historyPage = 'history.page';
  static const String execProfileList = 'exec.profile.list';

  // 서버 → 클라이언트, AI 방 (§11.2, §11.4).
  static const String messageAccepted = 'message.accepted';
  static const String roomCreateFailed = 'room.create.failed';
  static const String messageUser = 'message.user';
  static const String messageDelivery = 'message.delivery';
  static const String messageDelta = 'message.delta';
  static const String screenSnapshot = 'screen.snapshot';
  static const String roomActivity = 'room.activity';
  static const String interactionResolved = 'interaction.resolved';
  static const String leaseLost = 'lease.lost';
  static const String roomHistoryCleared = 'room.history_cleared';
  static const String historyUnavailable = 'history.unavailable';
  static const String historyPageResult = 'history.page.result';
  static const String syncGap = 'sync.gap';
  static const String execProfileListResult = 'exec.profile.list.result';

  /// §10.2 의 13개 type (Rust `bridge_protocol::ROOM_COMMAND_TYPES` 와 같다).
  static const Set<String> roomCommands = {
    roomCreate,
    roomDelete,
    roomAttach,
    roomDisconnect,
    roomConnect,
    secretSubmit,
    inputSubmit,
    approvalSign,
    commandCancel,
    logStop,
    sessionKeepalive,
    approvalKeyEnroll,
    profileList,
  };

  static const Set<String> clientToServer = {
    syncRequest,
    roomList,
    messageSend,
    leaseAcquire,
    leaseRelease,
    approvalResponse,
    interactionInput,
    controlChallengeRequest,
    controlSigned,
    ...roomCommands,
    roomReady,
    roomStart,
    roomStop,
    messageKey,
    roomResize,
    historyPage,
    execProfileList,
  };

  static const Set<String> serverToClient = {
    messageOutput,
    roomState,
    approvalRequest,
    approvalResolved,
    interactionDetected,
    sessionEnded,
    error,
    syncSnapshot,
    syncComplete,
    hello,
    roomListResult,
    connectionState,
    hostkeyPending,
    secretRequest,
    sessionExpiring,
    cwdUpdated,
    commandPrepared,
    approvalChallenge,
    commandState,
    outputChunk,
    logBatch,
    streamGap,
    logState,
    resultTruncated,
    sftpList,
    dbResultSchema,
    dbResultRows,
    dbResultDone,
    queryUnsupported,
    approvalKeyPending,
    roomDeleted,
    profileListResult,
    messageAccepted,
    roomCreateFailed,
    messageUser,
    messageDelivery,
    messageDelta,
    screenSnapshot,
    roomActivity,
    interactionResolved,
    leaseLost,
    roomHistoryCleared,
    historyUnavailable,
    historyPageResult,
    syncGap,
    execProfileListResult,
  };
}
