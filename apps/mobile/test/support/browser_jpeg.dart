// 에이전트 브라우저 시험용 JPEG 모양: SOI, SOF0(w·h), 채움, EOI. 디코드되지는 않는다(머리만 본다).
import 'dart:typed_data';

Uint8List browserJpeg(int w, int h, {int length = 64}) {
  final head = <int>[
    0xff, 0xd8, // SOI
    0xff, 0xc0, 0x00, 0x0b, 0x08, h >> 8, h & 0xff, w >> 8, w & 0xff, 0x01, 0x01, 0x11, 0x00,
  ];
  final b = Uint8List(length < head.length + 2 ? head.length + 2 : length);
  b.setAll(0, head);
  b[b.length - 2] = 0xff;
  b[b.length - 1] = 0xd9;
  return b;
}
