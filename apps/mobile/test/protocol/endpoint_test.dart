import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;

void main() {
  const hosts = ['192.168.0.10', '[2001:db8::1]', 'bridge.example'];

  test('Dart Uri drops :443 for https, so it cannot be used as is', () {
    final uri = Uri.parse('https://h:443');
    expect(uri.hasPort, isFalse);
    expect(uri.toString(), 'https://h');
  });

  test('port 443 is accepted and kept in the text given to native', () {
    for (final host in hosts) {
      for (final (scheme, path) in [('https', ''), ('wss', '/v1/ws')]) {
        final text = '$scheme://$host:443$path';
        final uri = parseEndpoint('t', text, scheme, allowPath: path != '');
        expect(uri.port, 443);
        expect(endpointText(uri), text);
      }
    }
  });

  test('other ports survive the round trip too', () {
    for (final host in hosts) {
      for (final port in [1, 80, 18444, 65535]) {
        final text = 'https://$host:$port';
        expect(endpointText(parseEndpoint('t', text, 'https')), text);
      }
    }
  });

  test('a missing or malformed port is rejected', () {
    for (final host in hosts) {
      for (final rest in [
        '',
        '/',
        ':',
        ':/',
        ':0',
        ':0443',
        ':65536',
        ':443443',
        ':+443',
        ':443 ',
        ':443\n',
      ]) {
        for (final scheme in ['https', 'wss']) {
          expect(
            () => parseEndpoint('t', '$scheme://$host$rest', scheme),
            throwsProto(ProtocolErrorCodes.invalid),
            reason: '$scheme://$host$rest',
          );
        }
      }
    }
  });

  // PROTOCOL.md §2.1 "QR host", Rust `bridge-daemon::config::is_host_name` 과 같은 규칙.
  final longLabel = 'a' * 63;
  final validHosts = [
    '192.168.0.10',
    '0.0.0.1',
    '255.255.255.255',
    '[::1]',
    '[2001:db8::1]',
    '[fd00::1]',
    '[::ffff:192.168.0.1]',
    '[1:2:3:4:5:6:7:8]',
    'h',
    'home-pc',
    'Home.Example',
    '3pc.local', // 첫 label 은 숫자로 시작해도 된다.
    'a-b.c-d',
    'x1.y2',
    '$longLabel.example',
    // 253자: 63 + 1 + 63 + 1 + 63 + 1 + 61
    '$longLabel.$longLabel.$longLabel.${'a' * 61}',
  ];
  final invalidHosts = [
    // 이름 규칙
    'my_pc', // 밑줄
    'my_pc.local',
    'home.', // 끝의 점
    '.home', // 앞의 점
    'a..b', // 빈 label
    '-home', // 하이픈으로 시작
    'home-',
    'a.-b.c',
    'a.b-.c',
    '3pc', // 마지막 label 이 숫자로 시작
    'home.1x',
    'example.123',
    '1.2.3', // IPv4 가 아니고 마지막 label 이 숫자
    '1.2.3.4.5',
    '256.1.1.1',
    '01.2.3.4', // 선행 0
    '1.2.3.04',
    '0.0.0.0', // 미지정 주소
    '${'a' * 64}.example', // label 64자
    '$longLabel.$longLabel.$longLabel.${'a' * 62}', // 254자
    // IPv6
    '[::]', // 미지정
    '[0:0:0:0:0:0:0:0]',
    '[::0.0.0.0]',
    '[fe80::1%25eth0]', // zone ID
    '[fe80::1%eth0]',
    '[::1.2.3]',
    '[::ffff:01.2.3.4]',
    '[::ffff:256.1.1.1]',
    '[1.2.3.4]', // 대괄호 안의 IPv4
    '[home]',
    '[]',
    '[:]',
    '[1:2:3:4:5:6:7:8:9]',
    '[1::2::3]',
    '[12345::1]',
  ];

  test('valid hosts are accepted for https and wss, with port 443 too', () {
    for (final host in validHosts) {
      for (final port in [443, 18444]) {
        for (final (scheme, path) in [('https', ''), ('wss', '/v1/ws')]) {
          final text = '$scheme://$host:$port$path';
          final uri = parseEndpoint('t', text, scheme, allowPath: path != '');
          expect(uri.port, port, reason: text);
        }
      }
    }
  });

  test('invalid hosts are rejected for https and wss', () {
    for (final host in invalidHosts) {
      for (final port in [443, 18444]) {
        for (final (scheme, path) in [('https', ''), ('wss', '/v1/ws')]) {
          final text = '$scheme://$host:$port$path';
          expect(
            () => parseEndpoint('t', text, scheme, allowPath: path != ''),
            throwsProto(ProtocolErrorCodes.invalid),
            reason: text,
          );
        }
      }
    }
  });

  test('a bad host in one label does not hide behind a good one', () {
    // 호스트 규칙은 원문 전체에 적용된다 (Uri 가 정리한 값이 아니다).
    for (final text in [
      'https://Home_PC:443',
      'https://home.:443',
      'https://exa mple:443',
      'https://ex%41mple:443',
    ]) {
      expect(
        () => parseEndpoint('t', text, 'https'),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: text,
      );
    }
  });

  test('everything else that is not a plain endpoint is rejected', () {
    for (final text in [
      'wss://h:443',
      'HTTPS://h:443',
      'http://h:443',
      'https://:443',
      'https://u@h:443',
      'https://u:443@h',
      'https://::1:443',
      'https://[::1',
      'https://[zz]:443',
      'https://[fe80::1%25eth0]:443',
      'https://h:443?x',
      'https://h:443#x',
      'https://h:443/pair',
      'https://h:443/..',
      'https://h%2e:443',
      r'https://h\:443',
      '',
    ]) {
      expect(
        () => parseEndpoint('t', text, 'https'),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: text,
      );
    }
    // Uri 는 `..` 를 미리 없애므로 원문에서 검사해야 한다.
    for (final path in [
      '/a/../b',
      '/./a',
      '//a',
      '/%2e%2e/a',
      '/a?x',
      '/a#x',
    ]) {
      expect(
        () => parseEndpoint('t', 'wss://h:443$path', 'wss', allowPath: true),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: path,
      );
    }
  });
}
