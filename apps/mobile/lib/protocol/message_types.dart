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
  static const String approvalKeyCheck = 'approvalKey.check';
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
  static const String approvalKeyStatus = 'approvalKey.status';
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
  static const String historyClear = 'history.clear';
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
  static const String historyClearResult = 'history.clear.result';
  static const String syncGap = 'sync.gap';
  static const String execProfileListResult = 'exec.profile.list.result';

  // 클라이언트 → 서버, AI 단체방 (§12.2, `ai.group.v1`). `message.send`·`message.key` 는 위에 있다.
  static const String groupCreate = 'group.create';
  static const String groupInvite = 'group.invite';
  static const String groupRemove = 'group.remove';
  static const String participantStart = 'participant.start';
  static const String participantStop = 'participant.stop';
  static const String participantLimited = 'participant.limited';
  static const String participantNext = 'participant.next';

  /// 에이전트끼리 대화(`say_to`)를 멈춘다(§12.2, 설계 §6.2).
  static const String talkStopExchange = 'talk.stop_exchange';
  static const String aiProjectsList = 'ai.projects.list';
  static const String agentIcon = 'agent.icon';

  /// 에이전트가 올린 이미지의 한 조각(§12.2, 설계 §6.3).
  static const String imageGet = 'image.get';

  /// 이 기기가 lane 의 도구 목록(`participant.activity`)을 받겠다(§12.2, `ai.activity.v1` 일 때만).
  static const String activityWatch = 'activity.watch';

  /// 휴대폰 첨부(docs/design/attachments.md §3.1): 올리기 시작·조각·취소, 썸네일·원본 되읽기.
  static const String attachBegin = 'attach.begin';
  static const String attachPart = 'attach.part';
  static const String attachCancel = 'attach.cancel';
  static const String attachThumb = 'attach.thumb';
  static const String attachGet = 'attach.get';

  // 서버 → 클라이언트, AI 단체방 (§12.3).
  static const String participantState = 'participant.state';
  static const String messageRouteError = 'message.route_error';
  static const String aiProjectsListResult = 'ai.projects.list.result';
  static const String agentIconResult = 'agent.icon.result';
  static const String imageGetResult = 'image.get.result';

  /// lane 의 진행 중인 도구 목록(§12.3, 비영속, `activity.watch` 한 기기에만).
  static const String participantActivity = 'participant.activity';

  /// 휴대폰 첨부의 답(attachments.md §3.1). 요청 기기에만, 비영속.
  static const String attachReady = 'attach.ready';
  static const String attachAck = 'attach.ack';
  static const String attachDone = 'attach.done';
  static const String attachFailed = 'attach.failed';
  static const String attachCancelled = 'attach.cancelled';
  static const String attachThumbResult = 'attach.thumb.result';
  static const String attachGetResult = 'attach.get.result';

  /// 에이전트가 MCP `send_image`로 올린 이미지(§12.3, 영속, 바이트 없음).
  static const String messageImage = 'message.image';

  /// 이어 답하기의 한 단계(§12.3, 영속, 본문 없음).
  static const String relayStep = 'relay.step';

  /// 에이전트끼리 대화의 상태(§12.3, 영속, 본문 없음).
  static const String talkExchange = 'talk.exchange';

  // 클라이언트 → 서버, 작업·스케줄 (§13.1·§13.6, `ai.orch.v1`·`ai.sched.v1`).
  static const String taskGet = 'task.get';
  static const String taskCancel = 'task.cancel';
  static const String taskResumeHeld = 'task.resume_held';
  static const String taskApprove = 'task.approve';
  static const String taskReject = 'task.reject';
  static const String scheduleApprove = 'schedule.approve';
  static const String scheduleReject = 'schedule.reject';
  static const String schedulePause = 'schedule.pause';
  static const String scheduleResume = 'schedule.resume';
  static const String scheduleDelete = 'schedule.delete';
  static const String scheduleList = 'schedule.list';

  // 클라이언트 → 서버, 에이전트 확인 카드 (§13.7).
  static const String confirmAnswer = 'confirm.answer';

  // 서버 → 클라이언트, 작업·스케줄 (§13.1·§13.6).
  static const String taskState = 'task.state';
  static const String messageAgent = 'message.agent';
  static const String scheduleCard = 'schedule.card';
  static const String scheduleCardUpdate = 'schedule.card.update';
  static const String scheduleState = 'schedule.state';
  static const String scheduleOccurrence = 'schedule.occurrence';
  static const String scheduleClock = 'schedule.clock';
  static const String scheduleListResult = 'schedule.list.result';

  // 서버 → 클라이언트, 에이전트 확인 카드 (§13.7, 영속).
  static const String confirmCard = 'confirm.card';
  static const String confirmCardUpdate = 'confirm.card.update';

  // 에이전트 브라우저 (§13.9 저장된 로그인, §13.10 실시간 보기). 클라이언트 → 서버.
  static const String browserViewOpen = 'browser.view.open';
  static const String browserViewClose = 'browser.view.close';
  static const String browserViewAck = 'browser.view.ack';
  static const String browserControlStart = 'browser.control.start';
  static const String browserControlEnd = 'browser.control.end';
  static const String browserControlInput = 'browser.control.input';
  static const String browserCredentialApprove = 'browser.credential.approve';
  static const String browserCredentialReject = 'browser.credential.reject';
  static const String browserCredentialList = 'browser.credential.list';
  static const String browserCredentialRevoke = 'browser.credential.revoke';

  // 서버 → 클라이언트(모두 비영속).
  static const String browserState = 'browser.state';
  static const String browserFrame = 'browser.frame';
  static const String browserControl = 'browser.control';
  static const String browserCredentialRequest = 'browser.credential.request';
  static const String browserCredentialUpdate = 'browser.credential.update';
  static const String browserCredentialApprovals = 'browser.credential.approvals';

  // 기기 인증서 갱신 (PROTOCOL.md §1.3).
  static const String certRenew = 'cert.renew';
  static const String certRenewed = 'cert.renewed';

  // 서버 키 인계 (PROTOCOL.md §1.4): 다음 서버 키를 보관했다는 확인과 그 답.
  static const String serverKeyAck = 'server.keyAck';
  static const String serverKeyAcked = 'server.keyAcked';

  /// §10.2 의 14개 type (Rust `bridge_protocol::ROOM_COMMAND_TYPES` 와 같다).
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
    approvalKeyCheck,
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
    historyClear,
    execProfileList,
    groupCreate,
    groupInvite,
    groupRemove,
    participantStart,
    participantStop,
    participantLimited,
    participantNext,
    talkStopExchange,
    aiProjectsList,
    agentIcon,
    imageGet,
    activityWatch,
    attachBegin,
    attachPart,
    attachCancel,
    attachThumb,
    attachGet,
    taskGet,
    taskCancel,
    taskResumeHeld,
    taskApprove,
    taskReject,
    scheduleApprove,
    scheduleReject,
    schedulePause,
    scheduleResume,
    scheduleDelete,
    scheduleList,
    confirmAnswer,
    browserViewOpen,
    browserViewClose,
    browserViewAck,
    browserControlStart,
    browserControlEnd,
    browserControlInput,
    browserCredentialApprove,
    browserCredentialReject,
    browserCredentialList,
    browserCredentialRevoke,
    certRenew,
    serverKeyAck,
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
    approvalKeyStatus,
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
    historyClearResult,
    syncGap,
    execProfileListResult,
    participantState,
    messageRouteError,
    aiProjectsListResult,
    agentIconResult,
    imageGetResult,
    participantActivity,
    attachReady,
    attachAck,
    attachDone,
    attachFailed,
    attachCancelled,
    attachThumbResult,
    attachGetResult,
    messageImage,
    relayStep,
    talkExchange,
    taskState,
    messageAgent,
    scheduleCard,
    scheduleCardUpdate,
    scheduleState,
    scheduleOccurrence,
    scheduleClock,
    scheduleListResult,
    confirmCard,
    confirmCardUpdate,
    browserState,
    browserFrame,
    browserControl,
    browserCredentialRequest,
    browserCredentialUpdate,
    browserCredentialApprovals,
    certRenewed,
    serverKeyAcked,
  };
}
