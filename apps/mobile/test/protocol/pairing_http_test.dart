import 'dart:convert';

import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;
import 'name_rules_test.dart' show nameAccepted, nameRejected;

const _pairingId = '5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d';
const _deviceId = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';

String _b64url(List<int> b) => base64Url.encode(b).replaceAll('=', '');

void main() {
  group('PairingHttp', () {
    test('status token goes only in X-Agettalk-Pairing-Token header', () {
      expect(PairingHttp.tokenHeader, 'X-Agettalk-Pairing-Token');
      final token = _b64url(List.filled(32, 9));
      final path = PairingHttp.statusPath(_pairingId);
      expect(path, '/pair/v1/status/$_pairingId');
      expect(path.contains(token), isFalse);
      expect(PairingHttp.statusHeaders(token), {
        'X-Agettalk-Pairing-Token': token,
      });
    });

    test('statusPath requires a UUID pairingId', () {
      expect(() => PairingHttp.statusPath('../csr'), throwsArgumentError);
    });
  });

  group('PairingCsrRequest', () {
    test('encodes the Rust CsrRequest shape', () {
      final req = PairingCsrRequest(
        pairingToken: 'secret-token',
        csrDer: const [0x30, 0x82, 0x01],
        deviceName: 'My Phone',
        platform: 'android',
        clientCommitment: List.filled(32, 1),
      );
      final m = jsonDecode(req.encode()) as Map<String, Object?>;
      expect(m.keys.toSet(), {
        'pairingToken',
        'csrDer',
        'deviceName',
        'platform',
        'clientCommitment',
      });
      expect(m['csrDer'], base64.encode(const [0x30, 0x82, 0x01]));
      expect(m['clientCommitment'], _b64url(List.filled(32, 1)));
      expect(m['clientCommitment'], hasLength(43));
      expect(req.toString().contains('secret-token'), isFalse);
    });

    test('validates platform, commitment length and device name', () {
      PairingCsrRequest make({
        String platform = 'ios',
        int commitmentLen = 32,
        String name = 'n',
      }) => PairingCsrRequest(
        pairingToken: 't',
        csrDer: const [1],
        deviceName: name,
        platform: platform,
        clientCommitment: List.filled(commitmentLen, 0),
      );
      expect(() => make(platform: 'windows'), throwsArgumentError);
      expect(() => make(commitmentLen: 16), throwsArgumentError);
      expect(() => make(name: ''), throwsArgumentError);
      expect(() => make(name: 'a\nb'), throwsArgumentError);
      expect(() => make(name: 'x' * 257), throwsArgumentError);
    });

    test('device name uses the shared name rules (no emoji)', () {
      PairingCsrRequest make(String name) => PairingCsrRequest(
        pairingToken: 't',
        csrDer: const [1],
        deviceName: name,
        platform: 'ios',
        clientCommitment: List.filled(32, 0),
      );
      for (final n in nameRejected) {
        expect(() => make(n), throwsArgumentError, reason: n.runes.toString());
      }
      for (final n in nameAccepted) {
        expect(make(n).deviceName, n);
      }
    });
  });

  group('PairingCsrResponse', () {
    test('parses pairingId and decodes 32-byte serverNonce', () {
      final r = PairingCsrResponse.parse(
        jsonEncode({
          'pairingId': _pairingId,
          'serverNonce': _b64url(List.filled(32, 2)),
        }),
      );
      expect(r.pairingId, _pairingId);
      expect(r.serverNonce, List.filled(32, 2));
    });

    test('rejects bad nonces and unknown fields', () {
      final bodies = <Map<String, Object?>>[
        {'pairingId': _pairingId, 'serverNonce': _b64url(List.filled(16, 2))},
        {
          'pairingId': _pairingId,
          'serverNonce': base64.encode(List.filled(32, 2)),
        },
        {
          'pairingId': _pairingId,
          'serverNonce': _b64url(List.filled(32, 2)),
          'sas': '123456',
        },
      ];
      for (final body in bodies) {
        expect(
          () => PairingCsrResponse.parse(jsonEncode(body)),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });
  });

  group('PairingReveal', () {
    test('the body is exactly pairingId and clientNonce', () {
      expect(PairingHttp.revealPath, '/pair/v1/reveal');
      final nonce = _b64url(List.filled(32, 7));
      final request = PairingRevealRequest(
        pairingId: _pairingId,
        clientNonce: List.filled(32, 7),
      );
      expect(jsonDecode(request.encode()), {
        'pairingId': _pairingId,
        'clientNonce': nonce,
      });
      expect(request.toString(), isNot(contains(nonce)));
    });

    test('validates the pairing id and nonce length', () {
      for (final (id, length) in [('x', 32), (_pairingId, 31)]) {
        expect(
          () => PairingRevealRequest(
            pairingId: id,
            clientNonce: List.filled(length, 0),
          ),
          throwsArgumentError,
        );
      }
    });

    test('the response must be exactly pending_approval', () {
      PairingRevealResponse.check('{"status":"pending_approval"}');
      for (final body in [
        '{}',
        '[]',
        '',
        '{"status":"awaiting_reveal"}',
        '{"status":"approved"}',
        '{"status":"rejected"}',
        '{"status":null}',
        '{"status":"pending_approval","serverNonce":"x"}',
        '{"status":"approved","status":"pending_approval"}',
      ]) {
        expect(
          () => PairingRevealResponse.check(body),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: body,
        );
      }
    });
  });

  group('PairingStatusResponse', () {
    test('awaiting_reveal/pending/rejected carry only status', () {
      expect(
        PairingStatusResponse.parse('{"status":"awaiting_reveal"}').status,
        PairingStatus.awaitingReveal,
      );
      expect(
        PairingStatusResponse.parse('{"status":"pending_approval"}').status,
        PairingStatus.pendingApproval,
      );
      expect(
        PairingStatusResponse.parse('{"status":"rejected"}').status,
        PairingStatus.rejected,
      );
      expect(
        () => PairingStatusResponse.parse(
          jsonEncode({'status': 'rejected', 'deviceId': _deviceId}),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('approved requires every certificate field', () {
      final full = <String, Object?>{
        'status': 'approved',
        'deviceId': _deviceId,
        'certificateDer': base64.encode(const [1, 2, 3]),
        'caCertDer': base64.encode(const [4, 5]),
        'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
        'permissions': ['room.read', 'room.approve'],
      };
      final r = PairingStatusResponse.parse(jsonEncode(full));
      expect(r.deviceId, _deviceId);
      expect(r.certificateDer, [1, 2, 3]);
      expect(r.serviceEndpoint!.path, '/v1/ws');
      expect(r.permissions, ['room.read', 'room.approve']);
      for (final k in full.keys.where((k) => k != 'status')) {
        expect(
          () =>
              PairingStatusResponse.parse(jsonEncode(Map.of(full)..remove(k))),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: k,
        );
      }
      expect(
        () => PairingStatusResponse.parse(
          jsonEncode({...full, 'serviceEndpoint': 'ws://h:1/v1/ws'}),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      final on443 = PairingStatusResponse.parse(
        jsonEncode({...full, 'serviceEndpoint': 'wss://[::1]:443/v1/ws'}),
      );
      expect(endpointText(on443.serviceEndpoint!), 'wss://[::1]:443/v1/ws');
    });
  });

  group('PairingErrorBody', () {
    test('accepts documented codes only', () {
      expect(
        PairingErrorBody.parse('{"error":"pairing.locked_out"}').error,
        PairingErrorCodes.lockedOut,
      );
      for (final code in ['pairing.commitment_mismatch', 'emergency.locked']) {
        expect(PairingErrorBody.parse('{"error":"$code"}').error, code);
      }
      expect(
        () => PairingErrorBody.parse('{"error":"pairing.other"}'),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    // 아래 목록은 PROTOCOL.md §2.1 의 "HTTP 오류 본문" 목록과 Rust 소스
    // (`bridge-daemon/src/pairing_http.rs` 의 `map_err`·`lock_layer`, `server.rs` 의 408 응답,
    // `bridge-protocol` 의 `ErrorCode::EmergencyLocked`)를 읽고 손으로 옮긴 사본이다.
    // 이 테스트는 Rust 가 나중에 바뀌어도 스스로 알아차리지 못한다. Rust 쪽 코드를 바꾸면 이
    // 목록과 PairingErrorCodes 를 함께 고쳐야 한다.
    const spec = {
      'pairing.unauthorized',
      'pairing.already_used',
      'pairing.commitment_mismatch',
      'emergency.locked',
      'pairing.locked_out',
      'pairing.closed',
      'proto.invalid',
      'pairing.not_found',
    };
    const rustOnly = {'pairing.timeout', 'internal'};

    test('every documented and Rust error string is a known code', () {
      for (final code in {...spec, ...rustOnly}) {
        expect(PairingErrorCodes.all, contains(code), reason: code);
        expect(PairingErrorBody.parse('{"error":"$code"}').error, code);
      }
      // 반대로 알려진 코드는 모두 위 목록에 있다 (목록에 없는 코드를 몰래 추가하지 않는다).
      expect(PairingErrorCodes.all, {...spec, ...rustOnly});
    });
  });
}
