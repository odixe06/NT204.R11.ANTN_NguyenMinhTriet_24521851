# NT204.R11.ANTN_NguyenMinhTriet_24521851

**Bài tập lớn của sinh viên Nguyễn Minh Triết - môn IDPS - lớp NT204.R11.ANTN.**

Hệ thống IDS viết bằng Python, hiện gồm ba phần đã hoàn thành.

| phần | module | output |
| --- | --- | --- |
| Bài tập 1 | Packet Capture & Parser | `events.jsonl`: mỗi packet một event |
| Bài tập 2 | Decoder, Preprocessor, Flow/Connection Tracker | `events.jsonl` được bổ sung field decode, preprocess, flow; `flows.jsonl`: mỗi flow một dòng |
| Bài tập 3 | Core Engine và so khớp rule theo cú pháp Snort được hỗ trợ | `detections.jsonl` có một Detection Event cho mỗi rule khớp một packet |

## Module Packet Capture & Parser

Module đọc gói tin từ file pcap hoặc trực tiếp từ card mạng, bóc tách theo từng tầng,
nhận diện giao thức ứng dụng dựa trên payload, rồi ghi kết quả ra file JSON Lines.
Mỗi packet đọc được sinh ra đúng một event, kể cả packet hỏng hay không nhận diện được.

Phạm vi hỗ trợ:

| tầng | xử lý |
| --- | --- |
| data link | Ethernet: `src_mac`, `dst_mac`. Frame không dissect được bị đánh dấu `MALFORMED` |
| network | IPv4. Giao thức khác như ARP, IPv6 được gán `UNKNOWN` thay vì crash |
| transport | TCP, UDP. Các giao thức khác như ICMP được gán `UNKNOWN` |
| application | HTTP, DNS, SMTP |

Nhận diện giao thức ứng dụng đi theo hai bước: so khớp **payload thô** trước, nếu không
khớp thì mới dùng **bảng port** làm phương án dự phòng. `detection_method` ghi lại đã dùng
cách nào. Nhờ vậy HTTP trên port 8081 hay DNS trên port lạ vẫn được nhận ra.

## Module Decoder

Chuyển dữ liệu đang ở dạng mã hóa sang dạng phân tích được, **không ghi đè dữ liệu gốc**:
bản decode nằm ở field mới, field gốc trong `app` giữ nguyên.

| giao thức | dữ liệu | cách decode | field kết quả |
| --- | --- | --- | --- |
| HTTP | URI | percent-decoding cho path, `application/x-www-form-urlencoded` cho query, tức thêm `+` thành dấu cách | `uri_decoded` |
| HTTP | body có `Content-Type: application/x-www-form-urlencoded` | form decoding | `body_decoded` |
| HTTP | body có `Content-Type: text/html` hoặc `application/xhtml+xml` | HTML entity decoding, gồm entity tên và entity số | `body_decoded` |
| SMTP | body MIME có `Content-Transfer-Encoding: base64` | Base64 | `body_decoded` |
| SMTP | body MIME có `Content-Transfer-Encoding: quoted-printable` | Quoted-Printable, gồm soft line break | `body_decoded` |
| mọi text | byte payload | UTF-8, byte không hợp lệ thay bằng `�` | `body`, `payload_text` trong `app` |

`Content-Type` được so khớp không phân biệt hoa thường và bỏ qua tham số, ví dụ
`text/html; charset=utf-8` vẫn được nhận là HTML. Encoding `7bit`, `8bit`, `binary` được bỏ
qua vì không cần decode.

Body SMTP được decode nhờ **SMTP session tracking** gắn trên flow: khi client gửi `DATA` và
server trả `354`, flow chuyển sang pha data. Mọi packet của client trong pha này được phân
loại lại thành `message_type` là `data`, kể cả khi nội dung trông giống command. Encoding đọc
từ header MIME được lưu vào trạng thái của flow nên các packet data tiếp theo của cùng thư
vẫn biết cách decode. Dòng `.` kết thúc thư đưa flow về pha command, encoding được đặt lại cho
thư kế tiếp.

### Giá trị `decode_status`

Trạng thái chỉ được hạ xuống theo thứ tự `ok` → `partial` → `failed`, không bao giờ nâng lên.

| giá trị | khi nào |
| --- | --- |
| không có field | event không có dữ liệu nào cần decode |
| `ok` | mọi phần được decode trọn vẹn |
| `partial` | decode được một phần: có byte không phải UTF-8 hợp lệ, hoặc khối Base64 bị cắt lẻ |
| `failed` | không decode được: Base64 chứa ký tự lạ, encoding MIME không hỗ trợ, hoặc decoder ném exception |

## Module Preprocessor

Chuẩn hóa và kiểm tra event để các module phía sau nhận một biểu diễn nhất quán.

### Normalization

| dữ liệu | quy tắc | ví dụ |
| --- | --- | --- |
| `transport_protocol`, `app_protocol` | bỏ khoảng trắng hai đầu, viết hoa | `" tcp "` → `TCP` |
| `src_ip`, `dst_ip` | bỏ khoảng trắng, đưa về dạng chuẩn của `ipaddress` | `" 10.0.0.1 "` → `10.0.0.1` |
| `timestamp` | chuỗi hoặc số nguyên số đổi thành float | `"1790604355.5"` → `1790604355.5` |
| HTTP header name | viết thường; header trùng tên khác kiểu chữ được gộp bằng `, ` | `X-Test: one` và `x-TEST: two` → `x-test: one, two` |
| HTTP `Host` | domain viết thường, bỏ dấu `.` cuối, giữ port | `WWW.Example.COM.:80` → `www.example.com:80` |
| URI path | xử lý `.`, `..`, `//`; giữ kiểu chữ của path và giữ nguyên query | `/A/./b/../c//d/?q=1` → `/A/c/d/?q=1` |
| DNS name trong question và answer | viết thường, bỏ dấu `.` cuối | `WWW.ExAmPlE.CoM.` → `www.example.com` |

URI chuẩn hóa được ghi vào `uri_normalized`, lấy từ `uri_decoded` nếu có, nếu không thì từ
`app.uri`. Path giữ kiểu chữ vì theo RFC 3986 path phân biệt hoa thường.

### Missing data

| dữ liệu thiếu hoặc là `None` | giá trị điền |
| --- | --- |
| `errors`, `reason` | `[]` |
| `headers` của HTTP request và response | `{}` |
| `questions`, `answers` của DNS | `[]` |
| `commands` của SMTP command, `messages` của SMTP response | `[]` |
| key có giá trị `None` trong `app` | bị xóa khỏi `app` |
| event không có `app` | giữ `app` là `null`, không tạo dict rỗng |

### Validation và giá trị `preprocess_status`

Trạng thái chỉ được hạ xuống theo thứ tự `valid` → `partial` → `invalid`. Mỗi lần hạ đều
thêm một dòng vào `reason`.

| giá trị | khi nào |
| --- | --- |
| `valid` | mọi kiểm tra đều đạt |
| `partial` | 5-tuple vẫn đúng nhưng nội dung chưa trọn vẹn: `parse_status` là `PARTIAL`, `decode_status` là `partial` hoặc `failed`, `app_protocol` không thuộc `HTTP`, `DNS`, `SMTP`, `UNKNOWN`, `app_protocol` không khớp transport như HTTP trên UDP, hoặc TCP event thiếu `tcp_flags` |
| `invalid` | sai hoặc thiếu field Flow Tracker cần: `packet_id` không phải số dương, `timestamp` không phải float hữu hạn không âm, `source_type` khác `pcap`/`live`, IP thiếu hoặc sai, `transport_protocol` thiếu hoặc khác `TCP`/`UDP`, port thiếu hoặc ngoài khoảng 0 đến 65535, `ip_proto` không khớp transport, hoặc `parse_status` là `MALFORMED` |

Event có `parse_status` là `UNKNOWN`, `ip_version` khác 4 hoặc địa chỉ IPv6 được xem là
**unsupported**, `reason` có dòng bắt đầu bằng `unsupported:`.

### Policy và giá trị `processing_action`

| giá trị | khi nào |
| --- | --- |
| `pass` | event `valid` và được hỗ trợ |
| `mark` | event `partial`, `invalid` hoặc unsupported, policy tương ứng là `keep` |
| `drop` | event `invalid` với `invalid_policy: drop`, hoặc unsupported với `unsupported_policy: drop` |

Event `drop` không được ghi vào `events.jsonl` và không vào flow, nhưng vẫn được đếm trong
dòng tổng kết.

## Module Flow/Connection Tracker

Gom các packet cùng phiên giao tiếp thành một flow hai chiều, duy trì trạng thái và thống kê.

### Nhận diện flow và direction

- **Flow key** gồm `protocol` và hai endpoint `ip:port` đã được sắp xếp theo thứ tự cố định,
  nên packet A→B và B→A cho ra cùng một key.
- **`flow_id`** là 16 ký tự hex đầu của SHA-1 tính trên flow key và `start_time`. Vì
  `start_time` lấy từ timestamp của packet, chạy lại trên cùng pcap luôn ra cùng `flow_id`,
  còn hai lần kết nối cùng 5-tuple ở hai thời điểm khác nhau có `flow_id` khác nhau.
- **Endpoint A** là bên gửi packet đầu tiên của flow. Packet đi từ A là `forward`, packet đi
  từ B là `backward`.
- Event **không được đưa vào flow** khi có `processing_action` là `drop`, `preprocess_status`
  là `invalid`, hoặc thiếu thông tin để dựng 5-tuple như ARP, IPv6, ICMP.

### Client của flow và `FlowContext`

- Đề chỉ ghi "bộ rule của Snort" mà không nêu phiên bản, nên bài làm theo **ngữ nghĩa Snort 3**
  (xác định client của UDP, `dsize:<>` và `<=>`, `flow:established` của UDP). Chưa kiểm chứng
  Snort 2 xử lý dsize `<>` và UDP established có giống hệt Snort 3 hay không.
- Mỗi flow ghi nhận bên **client** (field nội bộ `_client_dir`, không ghi ra `flows.jsonl`),
  chỉ gán một lần:
  - TCP: `SYN` không `ACK` thì client là chiều của packet đó; `SYN-ACK` thì client là chiều
    ngược lại. Capture bắt giữa phiên, không thấy handshake, thì client là `None`.
  - UDP: theo `init_roles_udp` của Snort 3, bên gửi datagram đầu tiên của flow là client,
    bên nhận là server.
- `FlowTracker.context_of(event)` trả về `FlowContext`, một snapshot chỉ đọc gồm `flow_id`,
  `protocol`, `application_protocol`, `state`, `direction` của event, `from_client`
  (`True`, `False` hoặc `None` nếu không biết client) và `fwd_packet_count`,
  `bwd_packet_count` (số packet mỗi chiều tính đến event hiện tại). Trả `None` khi event không thuộc flow
  nào (bị drop, invalid, thiếu 5-tuple, hoặc `flow_id` không còn khớp flow trong bảng).
- UDP không có `Flow.state` (vẫn `None`), vì gán state cho UDP sẽ thêm field vào `flows.jsonl`
  và lệch với kết quả bài 2 đã nộp. Thay vào đó, `flow:established` của UDP được matcher suy
  ra từ dữ kiện: flow đã có packet cả hai chiều, tức `fwd_packet_count` và `bwd_packet_count`
  đều lớn hơn 0 (theo Snort 3). Context chỉ chứa dữ kiện, việc diễn giải thuộc matcher.
- Phải gọi `context_of` ngay sau `tracker.process(event)` và trước packet kế tiếp, để state
  đã gồm packet hiện tại và flow chưa bị thay thế.
- Hạn chế: tracker chỉ chuyển sang `ESTABLISHED` sau khi thấy handshake, nên luồng TCP bắt
  giữa phiên luôn ở `NEW`, có `from_client` là `None` và không bao giờ thỏa `flow:established`.

### TCP state machine

| trạng thái hiện tại | packet nhận | trạng thái mới |
| --- | --- | --- |
| mọi trạng thái chưa đóng | có `RST` | `RESET` |
| `NEW` | `SYN` | `HANDSHAKE` |
| `NEW`, `HANDSHAKE` | `SYN-ACK` | `HANDSHAKE`, ghi nhận đã thấy SYN-ACK |
| `HANDSHAKE` đã thấy SYN-ACK | `ACK` không có `SYN` | `ESTABLISHED` |
| `NEW`, `HANDSHAKE`, `ESTABLISHED`, `CLOSING` | `FIN` chỉ từ một phía | `CLOSING` |
| `NEW`, `HANDSHAKE`, `ESTABLISHED`, `CLOSING` | đã có `FIN` từ cả hai phía | `CLOSED` |
| `CLOSED`, `RESET` | packet khác | giữ nguyên, packet vẫn được tính vào thống kê |
| `CLOSED`, `RESET` | `SYN` không có `ACK` | flow cũ kết thúc với `end_reason` là `new_connection`, tạo flow mới |

Flow bắt đầu giữa chừng, tức packet đầu không phải `SYN`, giữ trạng thái `NEW`.

### UDP flow và idle timeout

- UDP không có trạng thái kết nối: các packet cùng 5-tuple hai chiều trong thời gian chưa
  vượt timeout thuộc cùng một flow.
- Mỗi flow hết hạn khi `clock - last_seen > timeout`, dùng `tcp_idle_timeout` cho TCP và
  `udp_idle_timeout` cho UDP.
- `clock` là timestamp lớn nhất đã thấy trong các packet, **không phải đồng hồ hệ thống**,
  nên kết quả với cùng một pcap luôn tái hiện được.
- Việc kiểm tra hết hạn chạy mỗi khi có packet hợp lệ mới. Flow hết hạn được ghi ra
  `flows.jsonl` ngay và xóa khỏi active table; packet sau đó cùng 5-tuple tạo flow mới.
- Khi kết thúc capture, mọi flow còn lại được ghi ra với `end_reason` là `end_of_capture`.

### Giá trị `end_reason`

| giá trị | khi nào |
| --- | --- |
| `timeout` | flow im lặng quá idle timeout |
| `end_of_capture` | flow còn mở khi hết pcap hoặc dừng live capture |
| `new_connection` | flow TCP đã `CLOSED` hoặc `RESET` mà gặp `SYN` mới cùng 5-tuple |

## Bài tập 3. Core Engine và so khớp rule

Core Engine nhận `Event` đã qua Decoder và Preprocessor cùng `FlowContext` của packet hiện tại.
Rule được nạp và lập chỉ mục một lần trước vòng xử lý. `EvaluationEngine` lấy các rule ứng viên,
gọi matcher cho từng rule và tạo một `DetectionEvent` cho mỗi rule khớp.

### Model dữ liệu

- `idscore/models/rule.py`: `Rule` có trạng thái `valid`, `invalid`, `unsupported` kèm
  `source_file`, `line_no`, `raw`, `reasons` để chỉ ra rule nằm ở đâu và vì sao bị loại.
  IP lưu dạng `IPv4Network` (`None` là `any`, IP đơn là `/32`), port lưu dạng `(low, high)`
  (`None` là `any`), mỗi `content` là một object riêng và giữ đúng thứ tự khai báo.
- `Rule.protocol` là `IP`, `TCP` hoặc `UDP`. **Quy ước của bài làm:** rule `ip` bắt buộc cả hai
  port là `any`, khác đi thì rule `invalid`.
- `dsize` có các toán tử `=`, `>`, `<`, `<>` (khoảng mở, không gồm hai đầu) và `<=>` (khoảng
  đóng, gồm hai đầu), theo ngữ nghĩa Snort 3.
- **Quy ước của bài làm** (chưa đối chiếu với Snort): `sid` và `msg` là bắt buộc, thiếu `rev`
  thì mặc định 1, `classtype` và `priority` mặc định `None`.
- `idscore/models/detection.py`: `DetectionEvent` lấy `timestamp` từ event (không dùng giờ hệ
  thống), có `packet_id` để tra về `events.jsonl`, và `to_dict()` nên dùng lại được
  `JsonlWriter`. Khác `Event.to_dict`, `to_dict()` của detection event luôn giữ đủ các key,
  thiếu giá trị (`priority`, `classtype`, `flow_id`, ...) thì ghi `null`, để schema cố định. Pattern
  `bytes` được ghi dạng đọc được, chẳng hạn byte NUL được viết là `|00|`.

### Cú pháp rule được hỗ trợ

| Nhóm | Cú pháp |
| --- | --- |
| Header | `alert`, protocol `tcp`/`udp`/`ip`, IPv4 đơn/CIDR/`any`, port đơn/range/`any`, hướng `->` và `<>` |
| Định danh | `msg`, `sid`, `rev` |
| Content | `content`, `nocase`, `offset`, `depth`, `distance`, `within` |
| Packet | `flags` cho TCP, `dsize` |
| Flow | `to_server`, `to_client`, `established`, `not_established` trong option `flow` |
| Phân loại | `classtype`, `priority` |

### Nạp, lập chỉ mục và so khớp rule

- **Định dạng file `.rules` (quy ước của bài làm):** mỗi rule nằm trên **một dòng**; dòng trống
  và dòng bắt đầu bằng `#` bị bỏ qua. Không hỗ trợ rule trải nhiều dòng.
- `rules/local.rules` là file mặc định của `detection.rule_files`, chỉ chứa rule hợp lệ, `sid`
  từ 1000000 trở lên (dải dành cho rule tự viết theo quy ước Snort). Mỗi rule có comment ghi
  packet kỳ vọng match trong pcap nào của `TEST/`. Rule sai cú pháp hoặc ngoài phạm vi dùng
  cho testcase được đặt trong file riêng ở `TEST/`, không để lẫn vào file mặc định.
- Bộ mặc định có 7 rule mẫu. [`rules/parser_check.rules`](rules/parser_check.rules) là bộ riêng
  để đối chiếu kết quả parse các rule hợp lệ, sai cú pháp và ngoài phạm vi.
- File được đọc dạng bytes, bỏ BOM UTF-8 đầu file, tách dòng theo `\n`, `\r\n` hoặc `\r` nên `line_no` khớp số
  dòng trong editor. Mỗi dòng được decode UTF-8 riêng: dòng sai encoding chỉ làm rule đó `invalid`,
  các dòng khác vẫn được nạp. Chỉ dòng **bắt đầu** bằng `#` là comment, `#` giữa dòng (như
  `content:"#"`) được giữ nguyên.
- **Giới hạn:** không hỗ trợ nối dòng bằng `\` cuối dòng như Snort 2 cho phép. Rule viết kiểu
  đó bị parser đánh `invalid`, không làm dừng chương trình.
- **Cú pháp options (quy ước của bài làm):** header là phần trước `(` đầu tiên, options nằm giữa
  `(` đầu và `)` cuối. Options tách ở `;` nằm ngoài ngoặc kép, `\"` không đóng ngoặc kép; `;`
  chưa escape bên trong ngoặc kép được chấp nhận (chưa chắc Snort 2 có chấp nhận). Keyword
  so khớp chính xác, chữ thường. Parser ghi đủ lỗi của rule rồi mới chốt status: có lỗi cú
  pháp thì `invalid`, chỉ có lỗi ngoài phạm vi thì `unsupported`.
- **Header (quy ước của bài làm):** đúng 7 token. Chỉ `alert` là hợp lệ, `log`/`pass`/`drop`/
  `reject`/`sdrop` là `unsupported`, action lạ là `invalid`. Protocol `tcp`/`udp`/`ip` hợp lệ,
  `icmp` là `unsupported`, tên khác (kể cả tên service như `http`) là `invalid` vì chưa chắc
  danh sách service của Snort 3. Direction chỉ có `->` và `<>`; `<-` là `invalid` vì Snort không
  có toán tử này. `any` viết đúng chữ thường. IP chỉ nhận `a.b.c.d` hoặc CIDR; IP có host bits
  như `10.0.0.5/24` là `invalid` (không tự đưa về `10.0.0.0/24`), netmask dạng
  `10.0.0.0/255.0.0.0` là `invalid`. Port `:b` hiểu là `0:b` (chưa chắc Snort lấy 0 hay 1),
  `a:` là `a:65535`. `!`, `[...]`, `$VAR` và IPv6 là `unsupported`.
- **Identification và content (quy ước của bài làm):**
  - `msg` và `content` dùng chung quy tắc escape: chỉ chấp nhận `\"`, `\\`, `\;`, `\` đi với ký tự
    khác là `invalid` (chưa chắc Snort có bỏ qua không). `msg` rỗng là `invalid`.
  - `sid`, `rev`, `priority` là số nguyên dương viết bằng chữ số ASCII. `sid` được đọc cả khi rule
    hỏng vì lý do khác, để `disabled_sids` tắt được. Không cảnh báo `sid` nhỏ hơn 1000000.
  - `classtype` chỉ kiểm tra dạng token `[A-Za-z0-9_-]+`, không kiểm tra có tồn tại trong
    `classification.config`.
  - `content:"a|41 42|b"` đổi thành bytes; `content:!"..."` là `unsupported`; pattern rỗng là
    `invalid`. Cú pháp modifier đặt sau dấu phẩy của Snort 3 (`content:"a", nocase;`) bị coi là
    `invalid` vì chưa rõ chi tiết.
  - `nocase` không có giá trị; `offset`, `distance` là số nguyên (cho phép âm, chưa kiểm chứng cận
    của Snort), `depth`, `within` phải lớn hơn 0. Modifier gắn vào content đứng ngay trước, đứng
    trước mọi content hoặc lặp trên cùng content là `invalid`.
  - Parser còn chặn: `depth`/`within` nhỏ hơn độ dài pattern, `distance`/`within` trên content đầu
    tiên, và `offset`/`depth` kết hợp `distance`/`within` trên cùng content (cả ba là `invalid`).
- **Flags, dsize, flow (quy ước của bài làm):**
  - `flags` nhận ký tự `F S R P A U C E` (chữ hoa hoặc thường), `0` là không cờ nào, modifier
    `+ * !` ở đầu hoặc cuối (chưa chắc Snort nhận những vị trí nào). Phần mask sau dấu phẩy
    (`flags:SF,12`) là `unsupported`; cờ lặp, ký tự lạ, `0` kèm cờ khác, nhiều modifier, hoặc rule
    không phải `tcp` là `invalid`.
  - `dsize` nhận `N`, `>N`, `<N`, `N<>M` (khoảng mở), `N<=>M` (khoảng đóng), số 0 đến 65535;
    `>=`, `<=`, `!` là `unsupported`.
  - `flow` nhận `to_server`/`to_client` (`from_client`/`from_server` là bí danh) và `established`/
    `not_established`; `stateless`, `no_stream`, `only_stream`, `no_frag`, `only_frag` là `unsupported`;
    mâu thuẫn, phần rỗng, lặp, từ lạ là `invalid`.
- **Keyword:** keyword Snort ngoài phạm vi (`pcre`, `byte_test`, `http_uri`, `flowbits`, `threshold`,
  `fast_pattern`, `gid`, ...) là `unsupported` vì nhiều keyword đổi vùng tìm của content, bỏ qua sẽ
  sinh cảnh báo sai; keyword không phải của Snort là `invalid`. **Riêng `reference` và `metadata`
  được bỏ qua** vì chỉ mang thông tin và có mặt trong gần như mọi rule chính thức. Keyword lặp
  (trừ `content` và modifier) là `invalid`; thiếu `sid` hoặc `msg` là `invalid`; rule chỉ có header,
  `msg`, `sid` vẫn `valid`.
- **Repository / index (quy ước của bài làm):** chỉ nhận rule `valid`; hai rule cùng `sid` thì giữ rule
  nạp trước (theo thứ tự `rule_files`), rule sau bị bỏ kèm cảnh báo (chưa chắc Snort xử lý thế nào;
  `gid` chưa hỗ trợ nên chỉ xét `sid`). Với từng protocol, index tách port nguồn và port đích.
  Khi chọn điều kiện để lập chỉ mục, port đơn được ưu tiên hơn range. Nếu hai phía cùng loại,
  ưu tiên phía đích. Rule `->` vào bucket của phía đã chọn.
  Rule `<>` vào cả hai phía. Nhóm `any` dùng chung trong một protocol và nhóm `ip` dùng chung
  cho TCP/UDP. `candidates(event)` gộp kết quả, loại trùng và giữ thứ tự nạp. Matcher kiểm tra
  đầy đủ IP, port và hướng. Ví dụ, rule TCP `->` có đích 80 được đưa vào danh sách ứng viên
  cho `40000 → 80`. Gói `80 → 40000` có thể lấy rule `<>` dùng port 80. `stats()` và
  `describe()` thống kê theo port, mỗi rule góp một lần.
- **Matcher: flags và dsize (quy ước của bài làm):** `flags` không modifier khớp khi tập cờ của packet
  bằng đúng tập của rule (`flags:0` chỉ khớp gói không cờ nào); `+` khớp khi packet có đủ cờ của rule;
  `*` khớp khi có ít nhất một cờ; `!` khớp khi **không cờ nào của rule được bật** (tài liệu Snort hiểu
  được theo hai cách, cách còn lại là phủ định của trường hợp không modifier; chưa chắc Snort cài đặt
  cách nào, `local.rules` không dùng `!`). `dsize` đo bằng `len(Event.payload)`; `<>` không gồm hai
  đầu, `<=>` gồm hai đầu. Event thiếu dữ liệu mà rule cần thì không khớp.
- **Matcher: flow và content (quy ước và giới hạn):**
  - `to_server`/`to_client` dựa vào `FlowContext.from_client`; flow bắt giữa phiên (không thấy SYN) có
    `from_client` là `None` nên rule có chiều không khớp, và TCP bắt giữa phiên không bao giờ thỏa
    `established`. `established` của TCP là `state == ESTABLISHED` (không tính `CLOSING`, nên gói FIN và
    dữ liệu sau FIN đầu tiên không khớp; chưa chắc Snort xử lý giai đoạn đóng thế nào); của UDP là flow đã
    có packet cả hai chiều.
  - Content tìm trong payload TCP/UDP của từng packet ở `Event.payload`. Dữ liệu HTTP/DNS/SMTP đã
    decode và URI đã chuẩn hóa vẫn nằm trong `Event` để tra cứu. `nocase` chỉ đổi chữ ASCII.
    Content không có modifier vị trí tìm trên
    toàn payload; `offset`/`depth` tính `[offset, offset + depth)`; `distance`/`within` tính từ cuối lần khớp
    trước, `within` đo từ chỗ bắt đầu tìm (`cursor + distance`), cách hiểu này chưa chắc giống Snort khi
    `distance` khác 0. `offset`/`distance` âm được kẹp về 0.
  - **Không backtracking:** mỗi content lấy lần khớp đầu tiên trong cửa sổ, nên có thể sót khi pattern đầu
    xuất hiện nhiều lần.
- Việc đánh `invalid` (ví dụ rule `ip` có port khác `any`) thuộc Rule Parser & Validator,
  loader chỉ đọc file và chuyển từng dòng sang parser.

| File trong `idscore/detection/` | Trách nhiệm | Commit tiêu biểu |
| --- | --- | --- |
| [`loader.py`](idscore/detection/loader.py) | Chọn file theo config, tách dòng, lọc SID bị tắt và log kết quả nạp | `9fba06e`, `b96635f`, `ec417d8`, `21690e6` |
| [`rule_parser.py`](idscore/detection/rule_parser.py) | Chuyển từng dòng rule thành `Rule` với trạng thái và lý do | `e275bda`, `7f6f38b`, `6fae884`, `1cd68cd` |
| [`repository.py`](idscore/detection/repository.py) | Lưu rule hợp lệ, loại SID trùng và trả ứng viên theo protocol, phía port và port | `e5c9912`, `4f4170c`, `48b77ea` |
| [`matcher.py`](idscore/detection/matcher.py) | Kiểm tra header, flags, dsize, flow rồi content. Trả vị trí match hoặc `None` | `ccc719c`, `3a91dcb`, `fa93c70` |
| [`engine.py`](idscore/detection/engine.py) | Đánh giá toàn bộ ứng viên theo thứ tự nạp, cô lập lỗi từng rule và đếm kết quả | `d62285b`, `a847992` |
| [`generator.py`](idscore/detection/generator.py) | Tạo một `DetectionEvent` từ rule đã khớp và dữ liệu của packet | `cdc1d0d` |

`FlowContext` được thêm ở `f8ea22b`. Các commit `af92a82`, `5f1f207` và `06aa245` nối
engine vào CLI, ghi `detections.jsonl` và thêm thống kê cuối lượt chạy. Mọi thao tác so khớp
diễn ra trên model nội bộ. CLI chịu trách nhiệm ghi output.

## Bài tập 4. Alert và Report

### Tạo và lưu alert

Khi bật Alert, CLI chuyển từng `DetectionEvent` cho [Alert Manager](idscore/alerting/manager.py) và vẫn ghi `detections.jsonl`. Manager kiểm tra SID, message, timestamp, IP, transport protocol và các trường tùy chọn có giá trị. Detection không hợp lệ bị từ chối kèm lý do. Detection hợp lệ được ánh xạ severity rồi lọc theo SID hoặc ngưỡng severity trước khi lưu.

Mỗi [alert](idscore/models/alert.py) mới có `alert_id` dạng UUID, `sid`, `msg`, `severity`, `src_ip`, `dst_ip` và `protocol`. Các trường `src_port`, `dst_port`, `application_protocol`, `flow_id` và `classtype` có thể là `null`. `timestamp`, `first_seen` và `last_seen` dùng Unix timestamp theo giây. Khi tạo nhóm, ba mốc bằng nhau và `count = 1`.

[Kho SQLite](idscore/alerting/repository.py) gom theo `(sid, src_ip, dst_ip)` trong cửa sổ `[first_seen, first_seen + window_seconds)`. Khi gộp, nhóm giữ ID và dữ liệu của detection mở nhóm, tăng `count` và cập nhật `last_seen` bằng mốc lớn hơn. Khi không còn nhóm phù hợp hoặc đã tắt gom nhóm, kho tạo hàng mới. `AlertRepository.query()` hỗ trợ kết hợp khoảng thời gian theo `first_seen`, severity, SID, IP nguồn và IP đích.

### Cấu hình Alert và Report

Đặt `alert.enabled: true` trong YAML dùng khi capture. YAML chỉ cần khai báo các giá trị muốn đổi. Các mặc định nằm trong [config/default.yaml](config/default.yaml).

| Key | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `alert.enabled` | `false` | Bật lưu alert khi đọc PCAP hoặc bắt gói trực tiếp |
| `alert.priority_map` | `null` | Dùng mapping tích hợp `1 → CRITICAL`, `2 → HIGH`, `3 → MEDIUM`, `4 → LOW`. Mapping YAML tùy chỉnh thay thế toàn bộ mapping tích hợp |
| `alert.fallback_severity` | `LOW` | Severity khi priority thiếu hoặc ngoài mapping |
| `alert.minimum_severity` | `LOW` | Mức thấp nhất được lưu, tính cả alert bằng ngưỡng |
| `alert.suppressed_sids` | `[]` | Danh sách SID bị lọc khỏi kho alert |
| `alert.suppressed_src_ips` | `[]` | IP hoặc dải CIDR nguồn bị lọc, ví dụ `10.0.0.0/24` |
| `alert.suppressed_dst_ips` | `[]` | IP hoặc dải CIDR đích bị lọc |
| `alert.suppressed_protocols` | `[]` | Transport protocol bị lọc, chỉ nhận `TCP` hoặc `UDP` |
| `alert.suppressed_application_protocols` | `[]` | Application protocol bị lọc, ví dụ `HTTP`, `DNS` |
| `alert.aggregation.enabled` | `true` | Bật gom nhóm các detection lặp |
| `alert.aggregation.window_seconds` | `60` | Độ dài cửa sổ tính từ `first_seen`, theo giây |
| `alert.storage.type` | `sqlite` | Kiểu kho lưu alert |
| `alert.storage.path` | `logs/alerts.sqlite3` | Đường dẫn SQLite, tính từ thư mục chạy lệnh nếu là đường dẫn tương đối |
| `alert.console_output` | `false` | In một dòng trên `stderr` sau mỗi lần lưu hoặc cập nhật alert |
| `report.top_n` | `10` | Số mục tối đa trong mỗi bảng xếp hạng, nhận số nguyên dương |

### Xuất báo cáo

`python main.py report` đọc kho SQLite hiện có ở chế độ chỉ đọc. Dùng `--config` trỏ đến YAML có `alert.storage.path` của lượt capture. `--from` và `--to` là hai mốc ISO 8601 bắt buộc. Mốc không có offset được hiểu là UTC. Báo cáo chọn nhóm có `first_seen` trong `[from, to)`.

`--format text` là định dạng mặc định. Chọn `--format json` để xuất JSON. Chương trình ghi ra stdout hoặc ghi vào file khi có `--output`. File báo cáo phải khác kho alert và file cấu hình.

| Trường JSON | Ý nghĩa |
| --- | --- |
| `from_time`, `to_time` | Hai mốc của kỳ báo cáo, theo Unix timestamp tính bằng giây |
| `total_alerts`, `total_count` | Số nhóm trong kỳ và tổng `count` của các nhóm đó |
| `severity_counts` | Số nhóm theo severity, luôn có đủ bốn mức kể cả khi bằng 0 |
| `top_sids`, `top_classtypes`, `top_src_ips`, `top_dst_ips` | Danh sách cặp `[giá trị, số nhóm]`, xếp giảm dần theo số nhóm. Khi đồng hạng, SID tăng theo số, các khóa còn lại tăng theo thứ tự chuỗi. Classtype thiếu được bỏ qua |
| `transport_protocol_counts`, `application_protocol_counts` | Số nhóm theo từng giao thức, với `UNKNOWN` cho giá trị thiếu |
| `alerts_per_hour` | Số nhóm bắt đầu ở mỗi giờ UTC. Khóa JSON là Unix timestamp của đầu giờ, dạng chuỗi. Báo cáo text hiển thị giờ ở dạng ISO 8601 |

Khoảng rỗng hợp lệ trả hai tổng bằng 0 và đủ bốn mức severity. Các bảng còn lại rỗng và hiển thị `No data` trong bản text.

Lệnh `report` trả mã `0` khi xuất thành công, kể cả với khoảng rỗng. Mã `1` báo lỗi cấu hình, đọc kho hoặc ghi báo cáo. Mã `2` báo đối số không hợp lệ, ví dụ `--from` bằng hoặc muộn hơn `--to`.

### Ví dụ tạo alert rồi xuất báo cáo

Từ thư mục gốc dự án, chạy lại PCAP mẫu TC01 trong một thư mục riêng dưới `bonus_test/`. Cấu hình TC01 đã bật Alert và trỏ đến `alerts.sqlite3` trong thư mục chạy lệnh. Ví dụ in báo cáo text rồi ghi `report.json` từ cùng kho.

```bash
REPO=$PWD
D="$REPO/TEST/requirements4/t01_alert_creation"
mkdir -p "$REPO/bonus_test"
RUN=$(mktemp -d "$REPO/bonus_test/alert_report.XXXXXX")
cp "$D/config.yaml" "$D/test.rules" "$RUN/"

(
  set -e
  cd "$RUN"
  python "$REPO/main.py" --pcap "$D/input.pcap" --config config.yaml
  python "$REPO/main.py" report --config config.yaml \
    --from 2026-11-15T00:00:00Z --to 2026-11-15T00:01:00Z
  python "$REPO/main.py" report --config config.yaml \
    --from 2026-11-15T00:00:00Z --to 2026-11-15T00:01:00Z \
    --format json --output report.json
)
```

Kỳ báo cáo này có `total_alerts = 2` và `total_count = 2`. Hai alert đều có severity `HIGH`. Các file SQLite, JSON và log của lượt chạy nằm trong `$RUN`.

## Pipeline xử lý

```text
[ Packet Capture ]  (PcapCapture | LiveCapture)
       │
       ▼  yield (packet, timestamp)
┌──────────────────────────────────────────────────────────────┐
│ Bài 1: Processing Pipeline                                   │
│                                                              │
│  1. Event Init        → tạo Event rỗng + metadata            │
│  2. Ethernet Parser   → src_mac, dst_mac                     │
│  3. IPv4 Parser       → src_ip, dst_ip, ttl, ...             │
│  4. TCP/UDP Parser    → src_port, dst_port, flags, ...       │
│  5. Protocol Detector → app_protocol, detection_method       │
│  6. App Parser        → app dict, parse_status, errors       │
└──────────────────────────────────────────────────────────────┘
       │  Event
       ▼
┌──────────────────────────────────────────────────────────────┐
│ Bài 2                                                        │
│                                                              │
│  7. Decoder           → uri_decoded, body_decoded,           │
│                         decode_status                        │
│  8. Preprocessor      → normalize, fill missing, validate,   │
│                         policy: uri_normalized,              │
│                         preprocess_status, processing_action,│
│                         reason                               │
│  9. Flow Tracker      → flow_id, direction                   │
│                         + kiểm tra timeout, cập nhật         │
│                           thống kê, TCP state, SMTP session  │
└──────────────────────────────────────────────────────────────┘
       │  Event + FlowContext (tracker.context_of)
       ▼
┌──────────────────────────────────────────────────────────────┐
│ Bài 3: Core Engine                                           │
│                                                              │
│  Khởi động: Rule Loader → Rule Parser & Validator            │
│             → Rule Repository / Indexer (nạp một lần)        │
│                                                              │
│ 10. Evaluation Engine → ứng viên theo protocol và phía port │
│                         bỏ qua event drop                    │
│ 11. Matching Engine   → header, flags, dsize, flow, content  │
│ 12. Event Generator   → DetectionEvent cho mỗi rule khớp     │
└──────────────────────────────────────────────────────────────┘
       │                      │                        │
       │ event.to_dict()      │ flow hết hạn, flow     │ mỗi rule khớp
       │ trừ event drop       │ còn lại khi kết thúc   │ là một dòng
       ▼                      ▼                        ▼
[ Event Writer ]       [ Flow Writer ]         [ Detection Writer ]
  events.jsonl           flows.jsonl             detections.jsonl

                 [ Runtime Logger ] ids.log
```

- Mỗi tầng của bài 1 chỉ chạy một parser: pipeline hỏi `can_parse()` rồi gọi `parse()` của
  parser đầu tiên nhận packet. Parser tầng ứng dụng được chọn theo `app_protocol` mà detector
  vừa gán.
- Mỗi bước 7, 8, 9 có guard riêng trong `cli.py`: exception của một bước được ghi vào `errors`
  với tiền tố `cli:` và log, các bước sau và packet sau vẫn chạy tiếp.
- Rule được nạp và index một lần trước vòng lặp. Không dựng được engine thì dừng với exit code 1;
  rule `invalid`/`unsupported` chỉ sinh cảnh báo và bị bỏ, không làm dừng chương trình.
- `tracker.context_of(event)` được gọi ngay sau Flow Tracker để chụp trạng thái flow tại đúng packet
  đó, ví dụ ACK cuối handshake đã thấy `ESTABLISHED`.
- Engine nhận mọi event kể cả event drop, tự bỏ qua và đếm vào `events_skipped`. Lỗi của một rule
  được chặn và đếm vào `rule_errors`, các rule khác và packet sau vẫn chạy tiếp.
- Core Engine làm việc với `Event` và `FlowContext` trong bộ nhớ, không truy cập packet của Scapy.
  Payload thô (`Event.payload`) được chép sẵn lúc parse TCP/UDP và không ghi vào `events.jsonl`.
- Khi bật Alert, CLI chuyển Detection Event vào Alert Manager để lọc, gom nhóm và lưu SQLite.
  Lệnh `report` tổng hợp dữ liệu từ kho SQLite sau lượt capture.

## Cài đặt

Môi trường phát triển là conda env tên `btids`, Python 3.12.

```bash
conda create -n btids python=3.12
conda activate btids
pip install -r requirements.txt
```

`requirements.txt`:

```text
scapy==2.7.0
PyYAML==6.0.3
pytest==9.1.1
```

## Cách chạy

Đọc từ file pcap:

```bash
python main.py --pcap data/pcap/sample.pcap
```

Bắt trực tiếp từ card mạng. Live capture cần quyền root, mà `sudo` không giữ conda env,
nên phải gọi bằng **đường dẫn tuyệt đối tới python của env**:

```bash
sudo /home/odixe/Tools/miniconda3/envs/btids/bin/python main.py --interface eth0
```

Dừng live capture bằng `Ctrl+C`: chương trình ghi nốt event cuối, ghi toàn bộ flow còn mở
rồi thoát với exit code 0.

### Tham số

| tham số | bắt buộc | mặc định | ý nghĩa |
| --- | --- | --- | --- |
| `--pcap` | chọn 1 trong 2 | | đường dẫn file pcap hoặc pcap.gz |
| `--interface` | chọn 1 trong 2 | | tên card mạng để bắt trực tiếp |
| `--output` | không | `logs/events.jsonl` | file JSONL chứa event, ghi ở chế độ append |
| `--flow-output` | không | `logs/flows.jsonl` | file JSONL chứa flow, ghi ở chế độ append, phải khác `--output` |
| `--detection-output` | không | `logs/detections.jsonl` | file JSONL chứa Detection Event, ghi ở chế độ append, phải khác hai file trên |
| `--log-file` | không | `logs/ids.log` | file log runtime, ghi ở chế độ append |
| `--config` | không | `config/default.yaml` | file YAML cấu hình |

Các file output đều ghi nối. Ví dụ dưới đây chạy lại T14 của bài 3 từ thư mục gốc dự án và ghi
kết quả vào một thư mục mới.

```bash
D=TEST/requirements3/t14_detection_event
OUT=$(mktemp -d)
python main.py --pcap "$D/input.pcap" --config "$D/config.yaml" \
  --output "$OUT/events.jsonl" \
  --flow-output "$OUT/flows.jsonl" \
  --detection-output "$OUT/detections.jsonl" \
  --log-file "$OUT/run_log.txt"
cat "$OUT/detections.jsonl"
```

### Cấu hình

Các nhóm cấu hình capture và detection trong `config/default.yaml` được minh họa bên dưới.
Xem thêm [cấu hình Alert và Report](#cấu-hình-alert-và-report).

```yaml
# giới hạn nội dung phần body parser lưu lại vào event
parser:
  max_body_bytes: 65536

# thời gian timeout khi k nhận packet mới đối với flow
flow:
  tcp_idle_timeout: 120
  udp_idle_timeout: 30

# keep/drop gói tin khi preprocessed xử lý
preprocess:
  invalid_policy: keep
  unsupported_policy: keep

# nạp rule cho detection; đường dẫn tương đối tính theo thư mục chạy lệnh
detection:
  rule_files:
    - rules/local.rules
  disabled_files: []
  disabled_sids: []
```

| key | giá trị hợp lệ | ý nghĩa |
| --- | --- | --- |
| `parser.max_body_bytes` | số nguyên lớn hơn 0 | số byte body HTTP và payload SMTP tối đa lưu vào `app` |
| `flow.tcp_idle_timeout` | số lớn hơn 0, đơn vị giây | idle timeout của flow TCP |
| `flow.udp_idle_timeout` | số lớn hơn 0, đơn vị giây | idle timeout của flow UDP |
| `preprocess.invalid_policy` | `keep` hoặc `drop` | xử lý event `invalid` |
| `preprocess.unsupported_policy` | `keep` hoặc `drop` | xử lý event unsupported |
| `detection.rule_files` | list chuỗi khác rỗng, có thể rỗng | các file `.rules` được nạp |
| `detection.disabled_files` | list chuỗi khác rỗng, có thể rỗng | file nằm trong `rule_files` nhưng tạm tắt |
| `detection.disabled_sids` | list số nguyên lớn hơn 0, có thể rỗng | `sid` của các rule bị tắt |

Các list trong nhóm `detection` được **thay thế toàn bộ** khi YAML khai báo. Đường dẫn rule tương
đối được tính từ thư mục chạy lệnh. Loader chuẩn hóa đường dẫn, bỏ mục trùng và nạp theo thứ tự
`rule_files`. Có thể tạm tắt file qua `disabled_files` hoặc rule qua `disabled_sids`. File thiếu
hoặc không đọc được sinh cảnh báo, các file khác vẫn được nạp. Dùng `rule_files: []` để chạy IDS
không có rule detection.

File config chỉ cần ghi các key muốn đổi, key còn lại lấy giá trị mặc định. Key không biết
được cảnh báo trong log rồi bỏ qua. File không tồn tại thì dùng toàn bộ giá trị mặc định.

### Kết quả trên terminal và exit code

Sau vòng capture, CLI in ba dòng tổng kết trên `stderr`. Ví dụ khi chạy lại T14 với chỉ mục theo phía port.

```text
Total packets: 12 (OK 12, PARTIAL 0, UNKNOWN 0, MALFORMED 0)
Dropped events: 0, flows created: 1, flows timed out: 0
Detection: events_evaluated=12 events_skipped=0 events_failed=0 candidates_total=6 avg_candidates=0.5 rules_indexed=1 matches_total=1 detections_written=1 rule_errors=0
```

- `events_evaluated` đếm event đã lấy được danh sách ứng viên, `events_skipped` đếm event bị
  preprocessor drop và `events_failed` đếm event gặp lỗi ở cấp evaluation. `rule_errors` đếm riêng
  lỗi khi match hoặc tạo detection cho từng rule.
- `candidates_total` đếm tổng lượt rule được chuyển tới matcher. `avg_candidates` là trung bình
  trên mỗi event đã đánh giá. Có thể so sánh với `rules_indexed` để xem indexer thu hẹp tập ứng viên.
- `detections_written` lệch `matches_total` nghĩa là có Detection Event ghi lỗi, chương trình in thêm
  một cảnh báo.
- File log có tổng kết nạp rule, gồm số file đọc được, số file lỗi, số rule theo trạng thái và số
  SID bị tắt. File log cũng có thống kê lập chỉ mục và số match theo từng SID, chẳng hạn
  `Matches by sid: 3140001=1`. Cảnh báo rule bị loại có file, dòng, lý do và SID nếu đọc được.

| exit code | trường hợp |
| --- | --- |
| 0 | chạy hết nguồn, hoặc người dùng bấm `Ctrl+C` |
| 1 | lỗi nguồn capture `CaptureError`, lỗi ghi file output `OSError`, config không hợp lệ, không dựng được detection engine, lỗi mở kho Alert khi đã bật, hoặc đường dẫn các file đầu ra xung đột |

Output JSONL được ghi vào các file riêng. Ngoài ba dòng tổng kết, terminal hiển thị log mức
`WARNING` trở lên. File runtime log lưu thêm chi tiết và traceback.

## Ví dụ output

Mỗi dòng là một record. Field nào không có giá trị thì bị lược khỏi JSON, trừ `detections.jsonl`
luôn giữ đủ 15 key.

### `events.jsonl`

HTTP request có URI percent-encoding, nguyên văn một dòng của testcase T01:

```json
{"packet_id":4,"timestamp":1791813414.171048,"source":"TEST/requirements2/t01_http_url_decode/input.pcap","source_type":"pcap","src_mac":"00:00:00:00:00:00","dst_mac":"00:00:00:00:00:00","src_ip":"127.0.0.1","dst_ip":"127.0.0.1","ip_version":4,"ttl":64,"ip_len":190,"ip_id":21178,"ip_proto":6,"ip_flags":"DF","frag_offset":0,"src_port":45892,"dst_port":8000,"transport_protocol":"TCP","seq":3829960998,"ack":362091946,"tcp_flags":"PSH-ACK","window":64,"payload_len":138,"app_protocol":"HTTP","detection_method":"payload","app":{"message_type":"request","method":"GET","uri":"/admin%2Fpanel/login.php?user=admin%27%20OR%201%3D1--&pass=a+b","version":"HTTP/1.1","headers":{"host":"127.0.0.1:8000","user-agent":"curl/8.5.0","accept":"*/*"},"body_len":0,"body":"","body_truncated":false,"body_text_status":"ok"},"parse_status":"OK","errors":[],"uri_decoded":"/admin/panel/login.php?user=admin' OR 1=1--&pass=a b","decode_status":"ok","uri_normalized":"/admin/panel/login.php?user=admin' OR 1=1--&pass=a b","preprocess_status":"valid","processing_action":"pass","reason":[],"flow_id":"4d1b59e292561f35","direction":"forward"}
```

SMTP data có body Base64, testcase T03, đã lược phần metadata và các field tầng dưới:

```json
{"packet_id":18,"src_port":36212,"dst_port":25,"transport_protocol":"TCP","app_protocol":"SMTP","detection_method":"port","app":{"message_type":"data","data_len":239,"payload_text":"From: alice@test.local\r\n...\r\nContent-Transfer-Encoding: base64\r\n\r\nWGluIGNow6BvLCDEkcOieSBsw6AgdGjGsCB0aOG7rSBuZ2hp4buHbSBUMDMgQmFzZTY0Lg==\r\n.\r\n","payload_truncated":false,"payload_text_status":"ok"},"parse_status":"OK","errors":[],"body_decoded":"Xin chào, đây là thư thử nghiệm T03 Base64.","decode_status":"ok","preprocess_status":"valid","processing_action":"pass","reason":[],"flow_id":"e034813dce5c4ba9","direction":"forward"}
```

Packet IPv4 hỏng header, nguyên văn một dòng của testcase T14:

```json
{"packet_id":1,"timestamp":1791818207.098691,"source":"TEST/requirements2/t14_malformed_event/input.pcap","source_type":"pcap","src_mac":"02:00:00:00:00:01","dst_mac":"02:00:00:00:00:02","src_ip":"10.0.0.1","dst_ip":"10.0.0.2","ip_version":4,"ttl":64,"ip_len":40,"ip_id":1,"ip_proto":6,"ip_flags":"","frag_offset":0,"parse_status":"MALFORMED","errors":["ipv4: invalid ihl: header is 12 bytes, captured 40","tcp: ip_proto is TCP but the TCP header is missing or shorter than 20 bytes"],"preprocess_status":"invalid","processing_action":"mark","reason":["transport_protocol: missing","src_port: missing","dst_port: missing","parse_status: MALFORMED"]}
```

Packet ARP không hỗ trợ, nguyên văn một dòng của testcase T14:

```json
{"packet_id":3,"timestamp":1791818207.09872,"source":"TEST/requirements2/t14_malformed_event/input.pcap","source_type":"pcap","src_mac":"02:00:00:00:00:01","dst_mac":"02:00:00:00:00:02","parse_status":"UNKNOWN","errors":[],"preprocess_status":"valid","processing_action":"mark","reason":["unsupported: parse_status UNKNOWN"]}
```

### `flows.jsonl`

Flow TCP HTTP đóng bằng FIN, nguyên văn của testcase T08:

```json
{"flow_id":"2f28d9706145c21e","protocol":"TCP","application_protocol":"HTTP","a_ip":"127.0.0.1","a_port":44238,"b_ip":"127.0.0.1","b_port":8000,"start_time":1791816511.760223,"last_seen":1791816511.761306,"duration":0.001083,"packet_count":12,"byte_count":1603,"fwd_packet_count":6,"fwd_byte_count":397,"bwd_packet_count":6,"bwd_byte_count":1206,"syn_count":2,"ack_count":11,"fin_count":2,"rst_count":0,"state":"CLOSED","end_reason":"end_of_capture"}
```

Flow UDP DNS, nguyên văn của testcase T10. Flow UDP không có các field riêng của TCP:

```json
{"flow_id":"87a6782bbc9f2fcb","protocol":"UDP","application_protocol":"DNS","a_ip":"172.18.124.92","a_port":43387,"b_ip":"8.8.8.8","b_port":53,"start_time":1791816986.157162,"last_seen":1791816986.200029,"duration":0.042867,"packet_count":2,"byte_count":180,"fwd_packet_count":1,"fwd_byte_count":80,"bwd_packet_count":1,"bwd_byte_count":100,"end_reason":"end_of_capture"}
```

### `detections.jsonl`

Rule `content:"../"` khớp request GET, nguyên văn của testcase T14 bài 3. `packet_id` và `flow_id`
dùng để tra ngược về `events.jsonl` và `flows.jsonl`; `start`/`end` là vị trí trong payload, `end`
không tính:

```json
{"packet_id":4,"timestamp":1793624568.839587,"sid":3140001,"rev":1,"msg":"Directory traversal detected","priority":1,"classtype":"web-application-attack","src_ip":"127.0.0.1","src_port":58568,"dst_ip":"127.0.0.1","dst_port":8000,"protocol":"TCP","application_protocol":"HTTP","flow_id":"e40b0a8faabe93ea","matches":[{"content":"../","buffer":"payload","start":5,"end":8}]}
```

Một packet khớp nhiều rule thì có nhiều dòng cùng `packet_id`, theo thứ tự nạp rule (testcase T13).
Rule không có `content` thì `matches` là `[]`; rule thiếu `priority`/`classtype` ghi `null`.

| Field | Nguồn và ý nghĩa |
| --- | --- |
| `packet_id`, `timestamp` | Số thứ tự packet trong lượt chạy và timestamp gốc của event |
| `sid`, `rev`, `msg`, `priority`, `classtype` | Định danh, mô tả và phân loại từ rule đã khớp |
| `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` | 5-tuple theo chiều packet thực tế, kể cả khi rule `<>` khớp theo chiều đảo |
| `application_protocol`, `flow_id` | Ưu tiên application protocol của packet, dùng protocol ứng dụng của flow nếu packet thiếu hoặc `UNKNOWN`. Lấy `flow_id` từ context khi có |
| `matches` | Danh sách kết quả theo thứ tự khai báo content. Mỗi phần tử có `content`, `buffer`, `start`, `end`. Hai vị trí tính theo byte, bắt đầu từ 0 và loại trừ `end` |

Đọc file bằng `jq`:

```bash
jq -c 'select(.parse_status != "OK") | {packet_id, parse_status, errors}' logs/events.jsonl
jq -r .preprocess_status logs/events.jsonl | sort | uniq -c
jq -c '{flow_id, protocol, state, packet_count, end_reason}' logs/flows.jsonl
jq -c '{packet_id, sid, msg, matches}' logs/detections.jsonl
jq -r .sid logs/detections.jsonl | sort | uniq -c
```

## Schema của event

Định nghĩa trong `idscore/models/event.py`. Field có giá trị `None` bị `to_dict()` lược bỏ,
nên một dòng JSONL chỉ chứa những gì thực sự có giá trị.

| nhóm | field | kiểu | mô tả |
| --- | --- | --- | --- |
| metadata | `packet_id` | int | số thứ tự packet trong lượt chạy, bắt đầu từ 1, khớp số thứ tự trong Wireshark |
| | `timestamp` | float | thời điểm bắt packet, epoch giây |
| | `source` | str | đường dẫn pcap hoặc tên interface |
| | `source_type` | str | `pcap` hoặc `live` |
| data link | `src_mac`, `dst_mac` | str | địa chỉ MAC nguồn và đích |
| network | `src_ip`, `dst_ip` | str | địa chỉ IP nguồn và đích |
| | `ip_version` | int | phiên bản IP, phải là 4 |
| | `ttl` | int | time to live |
| | `ip_len` | int | tổng độ dài IP do header khai báo |
| | `ip_id` | int | identification, dùng để ghép mảnh |
| | `ip_proto` | int | số hiệu giao thức tầng trên, 6 là TCP, 17 là UDP |
| | `ip_flags` | str | cờ IP, ví dụ `DF`, `MF`, `MF+DF`, rỗng nếu không bật cờ nào |
| | `frag_offset` | int | offset của mảnh, đơn vị 8 byte |
| transport | `src_port`, `dst_port` | int | port nguồn và đích |
| | `transport_protocol` | str | `TCP` hoặc `UDP` |
| | `seq`, `ack` | int | sequence và acknowledgement number, chỉ có ở TCP |
| | `tcp_flags` | str | tên các cờ nối bằng `-` theo thứ tự bit `FIN, SYN, RST, PSH, ACK, URG, ECE, CWR`, ví dụ `SYN-ACK`; rỗng nếu không bật cờ nào |
| | `window` | int | window size, chỉ có ở TCP |
| | `payload_len` | int | số byte payload trong segment này, đã trừ phần padding của Ethernet |
| | `payload` | bytes | byte thô của payload, `b""` nếu có transport mà không có data, `None` nếu không parse được transport; **không ghi ra `events.jsonl`**, chỉ dùng trong bộ nhớ cho detection |
| application | `app_protocol` | str | `HTTP`, `DNS`, `SMTP`, hoặc `UNKNOWN` khi có payload mà không nhận diện được |
| | `detection_method` | str | `payload` hoặc `port`; không có field này nghĩa là không nhận diện được |
| | `app` | dict | dữ liệu do parser tầng ứng dụng bóc tách, không chứa giá trị `None` |
| trạng thái parse | `parse_status` | str | `OK`, `PARTIAL`, `UNKNOWN`, `MALFORMED` |
| | `errors` | list[str] | danh sách message lỗi, mỗi message có tiền tố là tầng hoặc module phát sinh |
| decode | `uri_decoded` | str | URI HTTP sau khi decode |
| | `body_decoded` | str | body HTTP hoặc body MIME của SMTP sau khi decode |
| | `decode_status` | str | `ok`, `partial`, `failed`; không có nếu không có gì để decode |
| preprocess | `uri_normalized` | str | URI sau khi chuẩn hóa path |
| | `preprocess_status` | str | `valid`, `partial`, `invalid` |
| | `processing_action` | str | `pass`, `mark`, `drop` |
| | `reason` | list[str] | lý do hạ `preprocess_status`, lý do unsupported và lý do drop |
| flow | `flow_id` | str | id của flow chứa event; không có nếu event không vào flow |
| | `direction` | str | `forward` hoặc `backward` |

### Ý nghĩa `parse_status`

Thứ tự ưu tiên giảm dần, một parser chỉ được hạ trạng thái xuống, không bao giờ nâng lên.

| status | khi nào |
| --- | --- |
| `MALFORMED` | lỗi cấu trúc ở tầng link, network hoặc transport: số byte ít hơn độ dài header tối thiểu, `ip_len` hoặc `dataofs` khai báo lớn hơn số byte thực có, hoặc đọc byte ném exception |
| `PARTIAL` | các tầng dưới parse xong, nhưng parser tầng ứng dụng gặp lỗi cấu trúc, ví dụ HTTP header bị cắt giữa chừng |
| `UNKNOWN` | packet hợp lệ nhưng mang giao thức không hỗ trợ: ARP, IPv6, ICMP, hoặc mảnh IP phía sau |
| `OK` | mọi tầng có mặt đều được bóc tách trọn vẹn. Gói handshake `payload_len` bằng 0 và mảnh IP có `frag_offset` lớn hơn 0 cũng là `OK` |

Tiền tố trong `errors` cho biết lỗi đến từ đâu: `frame:`, `ipv4:`, `tcp:`, `udp:`, `http:`,
`dns:`, `smtp:`, `app_detector:` là lỗi của parser; `pipeline:` là parser ném exception ra
ngoài; `decoder:` là lỗi của Decoder; `preprocessor:` là lỗi của Preprocessor; `flow:` là
lỗi của Flow Tracker; `cli:` là lỗi bị guard trong `cli.py` bắt được khi xử lý hoặc ghi
packet đó.

### Dict trong field `app` theo từng giao thức

- HTTP
  - request: `message_type`, `method`, `uri`, `version`, `headers`, `body_len`, `body`,
    `body_truncated`, `body_text_status`
  - response: `message_type`, `version`, `status_code`, `reason`, `headers`, `body_len`,
    `body`, `body_truncated`, `body_text_status`
  - segment tiếp nối không có start line: `message_type` là `continuation` kèm `body_len`
    và các field body
- DNS: `transaction_id`, `message_type` là `query` hoặc `response`, `opcode`, `rcode`,
  `flags`, bốn count, `questions` gồm `name`, `qtype`, `qclass`, `qtype_name` và `answers`
  gồm `name`, `type`, `class`, `ttl`, `type_name`, `rdata`
- SMTP
  - command: `message_type`, `commands` gồm `verb`, `argument`, thêm `address` với `MAIL` và `RCPT`
  - response: `message_type`, `code`, `messages`, `final`
  - xử lý được nhiều dòng trong một segment, ví dụ chuỗi `250-...`
  - nội dung thư sau lệnh `DATA`: `message_type` là `data` kèm `data_len`
  - mọi message SMTP có thêm `payload_text`, `payload_truncated`, `payload_text_status`
  - packet bị session tracking phân loại lại thành data có thêm `reclassified_from` ghi loại cũ

`body_text_status` và `payload_text_status` là kết quả decode UTF-8 của riêng phần text đó:
`ok` hoặc `partial`. Giá trị này được gộp vào `decode_status` của event.

## Schema của flow

Định nghĩa trong `idscore/models/flow.py`. Field có giá trị `None` và field nội bộ bắt đầu
bằng `_` bị `to_dict()` lược bỏ.

| nhóm | field | kiểu | mô tả |
| --- | --- | --- | --- |
| định danh | `flow_id` | str | 16 ký tự hex, ổn định với cùng một pcap |
| | `protocol` | str | `TCP` hoặc `UDP` |
| | `application_protocol` | str | giao thức ứng dụng đầu tiên nhận diện được trong flow, `UNKNOWN` được thay khi gặp giao thức cụ thể; không có nếu flow không mang payload |
| | `a_ip`, `a_port` | str, int | endpoint A, bên gửi packet đầu tiên |
| | `b_ip`, `b_port` | str, int | endpoint B |
| thời gian | `start_time` | float | timestamp packet đầu tiên |
| | `last_seen` | float | timestamp lớn nhất trong flow |
| | `duration` | float | `last_seen - start_time`, làm tròn 6 chữ số |
| tổng thể | `packet_count` | int | số packet của flow |
| | `byte_count` | int | tổng `ip_len` của các packet |
| hai chiều | `fwd_packet_count`, `fwd_byte_count` | int | packet và byte theo chiều A→B |
| | `bwd_packet_count`, `bwd_byte_count` | int | packet và byte theo chiều B→A |
| TCP | `syn_count`, `ack_count`, `fin_count`, `rst_count` | int | số packet có cờ tương ứng; chỉ có ở flow TCP |
| | `state` | str | `NEW`, `HANDSHAKE`, `ESTABLISHED`, `CLOSING`, `CLOSED`, `RESET`; chỉ có ở flow TCP |
| kết thúc | `end_reason` | str | `timeout`, `end_of_capture`, `new_connection` |

Một packet có nhiều cờ được tính vào mọi bộ đếm tương ứng, ví dụ `SYN-ACK` tăng cả
`syn_count` và `ack_count`.

## Testcase

Testcase cùng input, output và log nằm trong [TEST/](TEST/):

| bài | số testcase | bảng mapping và báo cáo |
| --- | --- | --- |
| Bài tập 1 | 12, `tc01` đến `tc12` | [TEST/requirements1/README.md](TEST/requirements1/README.md) |
| Bài tập 2 | 14, `t01` đến `t14` | [TEST/requirements2/README.md](TEST/requirements2/README.md) |
| Bài tập 3 | 14, `t01` đến `t14` | [TEST/requirements3/README.md](TEST/requirements3/README.md) |
| Bài tập 4 | 14, `t01` đến `t14` | [TEST/requirements4/README.md](TEST/requirements4/README.md) |

Mỗi testcase bài 2 là một thư mục gồm `input.pcap`, `events.jsonl`, `flows.jsonl`,
`run_log.txt` và script tạo input khi cần. Riêng t05, t06, t14 dùng thêm event giả đưa thẳng
vào chuỗi `Decoder`, `Preprocessor`, `FlowTracker`, vì parser không bao giờ sinh ra event
thiếu field hoặc sai kiểu; các script này chạy với `PYTHONPATH=.` từ thư mục gốc dự án.

### Testcase Core Engine

Các thư mục bên dưới chứa fixture và bằng chứng kiểm thử đã commit. T04 và T06 chạy trực tiếp
trên model và indexer. Các ca còn lại phát lại PCAP với cấu hình rule riêng. T02 và T03 dùng
PCAP của T01. Với T06, dùng script trong thư mục cập nhật để kiểm tra chỉ mục hiện tại.

| Ca | Nội dung đã kiểm tra | Bằng chứng |
| --- | --- | --- |
| T01 | Nạp rule hợp lệ và bỏ qua comment, dòng trống | [Log](TEST/requirements3/t01_load_rules/run_log.txt) |
| T02 | Rule sai cú pháp được báo `invalid`, rule hợp lệ vẫn chạy | [Log](TEST/requirements3/t02_invalid_rules/run_log.txt) |
| T03 | Keyword, protocol và action ngoài phạm vi được báo `unsupported` | [Log](TEST/requirements3/t03_unsupported_rules/run_log.txt) |
| T04 | Parse header TCP, IP đơn/CIDR/`any` và port đơn/range/`any` | [Log](TEST/requirements3/t04_header_parse/run_log.txt) |
| T05 | So khớp đúng chiều `->` và hai chiều `<>` | [Detection](TEST/requirements3/t05_direction/detections.jsonl) |
| T06 | Ứng viên TCP/UDP/`ip`, port nguồn/đích, range và `any`, giữ thứ tự nạp | [T06 cập nhật](TEST/requirements3/t06_indexer_update/README.md) |
| T07 | Rule sai header dừng trước bước tìm content | [Số lần gọi matcher content](TEST/requirements3/t07_header_mismatch/content_calls.txt) |
| T08 | Chiều flow và trạng thái `established` theo từng packet | [Trạng thái flow](TEST/requirements3/t08_flow/flow_states.txt) |
| T09 | Phân biệt hoa thường và xử lý `nocase` | [Detection](TEST/requirements3/t09_nocase/detections.jsonl) |
| T10 | Giới hạn tìm content theo `offset` và `depth` | [Detection](TEST/requirements3/t10_offset_depth/detections.jsonl) |
| T11 | Hai content dùng cửa sổ tương đối `distance` và `within` | [Detection](TEST/requirements3/t11_distance_within/detections.jsonl) |
| T12 | So khớp cờ TCP và kích thước payload với `flags`, `dsize` | [Detection](TEST/requirements3/t12_flags_dsize/detections.jsonl) |
| T13 | Một packet khớp nhiều rule sinh đầy đủ Detection Event | [Detection](TEST/requirements3/t13_multi_match/detections.jsonl) |
| T14 | Record có định danh rule, 5-tuple, application protocol, flow và vị trí match | [Detection](TEST/requirements3/t14_detection_event/detections.jsonl) |

## Lưu ý khi làm

### Bài tập 1: Packet Capture & Parser

- Output live có packet ARP. Đây là packet không phải IPv4, pipeline phải gán UNKNOWN cho loại này chứ không được crash khi tìm lớp IP.
- TCP header là 1 cờ có 8 bit, tương ứng với thứ tự `["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]`, lưu ý để detect chính xác.
- Bài tập yêu cầu không được chỉ sử dụng port để xác định protocol => phải kiểm tra payload thô để xem nội dung payload thay vì dùng layer dựng sẵn của scapy.
- Event không phụ thuộc Scapy vì Detector chỉ làm việc với event, còn parser sẽ tiếp xúc với scapy.
- Với file pcapng có linktype không hỗ trợ, các frame vẫn bị gán `MALFORMED`.
- Lỗi của chính chương trình cũng mang `parse_status` là `MALFORMED`, chỉ phân biệt được với packet hỏng thật qua tiền tố `cli:` trong `errors`. Đây là trade-off để giữ schema đúng 4 trạng thái đã chốt.

### Bài tập 2: Decoder, Preprocessor & Flow/Connection Tracker

- Chưa có TCP stream reassembly: Decoder chỉ làm việc trên từng packet. Body HTTP nằm ở segment khác với header sẽ không biết `Content-Type` nên không được decode; khối Base64 bị cắt giữa hai segment SMTP sẽ decode lỗi phần bị cắt và đánh dấu `partial`. Khi tạo input cho testcase decode phải đảm bảo header và body nằm chung một segment.
- SMTP session tracking giúp nhận đúng packet DATA và nhớ encoding qua nhiều packet của cùng thư, nhưng chỉ hoạt động khi flow bắt được cả lệnh `DATA` và mã `354`. Pcap bắt đầu giữa pha data sẽ không nhận ra packet data.
- Decoder giữ nguyên `app.uri`, `app.body`, `app.payload_text` và lưu bản decode trong các field riêng của `Event`.
- `parse_status` và `decode_status` tách riêng: packet parse đúng cấu trúc nhưng chứa byte không phải UTF-8 vẫn là `OK` ở `parse_status` và `partial` ở `decode_status`.
- Parser của bài 1 đã viết thường header name, nên normalization header ở Preprocessor chủ yếu đảm bảo nhất quán khi event đến từ nguồn khác. Path URI giữ nguyên kiểu chữ vì phân biệt hoa thường.
- Preprocessor chưa kiểm tra kiểu của `app`: event có `app` không phải dict vẫn được đánh `valid`. Parser không bao giờ sinh ra trường hợp này.
- `invalid` dành cho lỗi ở field Flow Tracker cần để dựng 5-tuple nên event bị loại khỏi flow; `partial` dành cho lỗi ở nội dung nên event vẫn được tính vào flow.
- Event bị `drop` vẫn được đếm trong dòng `Total packets`, số lượng hiện ở `Dropped events`, nên `Total packets` có thể lớn hơn số dòng của `events.jsonl`.
- Timeout tính theo timestamp của packet chứ không theo đồng hồ hệ thống, để chạy lại cùng pcap luôn ra cùng kết quả. Hệ quả là flow chỉ được kiểm tra hết hạn khi có packet mới đẩy clock lên; flow cuối cùng của pcap luôn kết thúc với `end_of_capture`.
- `flow_id` băm cả `start_time`, nên cùng 5-tuple nhưng kết nối lại sau timeout hoặc sau khi đóng sẽ là flow khác với `flow_id` khác.
- `--output` và `--flow-output` phải là hai file khác nhau: hai writer cùng append một file sẽ làm lẫn hai schema.

### Bài tập 3: Core Engine

- `JsonlWriter` mở file ở chế độ append: chạy lại vào cùng file output sẽ nối thêm dòng chứ không ghi đè. Khi so sánh kết quả giữa hai lần chạy phải dùng thư mục output mới hoặc xóa file cũ trước.
- Parser loại `within` hoặc `depth` ngắn hơn pattern. T11 dùng content `admin` dài 5 byte và `distance:1; within:5` để tạo cửa sổ kết thúc sớm một byte so với vị trí match thực tế.
- `flow:not_established` khớp mọi packet ngoài trạng thái `ESTABLISHED`, kể cả gói FIN của client khi flow đã `CLOSED` (T08). Muốn chỉ bắt gói mở kết nối thì thêm `flags:S`. Ngược lại ACK cuối handshake đã thấy `ESTABLISHED` nên khớp rule `established`.
- Rule không có `content` khớp mọi packet qua được header, flags, dsize, flow. Ở T13 rule `flow:to_server,established` khớp GET và thêm 3 gói ACK của client.
- `dsize` đo payload TCP/UDP thật, nên giá trị trong rule test phải lấy từ pcap (request GET của T12 dài 81 byte), không tính tay từ lệnh `curl`.
- AppArmor profile của `tcpdump` không cho nhận signal từ tiến trình khác, `kill` bị từ chối kể cả khi chạy `sudo`. Khi tạo pcap chỉ dừng được bằng `Ctrl+C` ở chính terminal chạy `tcpdump`, hoặc dùng `-G`/`-W` để `tcpdump` tự thoát.

## Mục đích khi sử dụng các công cụ AI

#### Mục đích:

- Thiết kế cấu trúc thư mục dự án
- Kiểm tra syntax và logic của các đoạn code, cải thiện hoặc chỉnh sửa style code để tối ưu.

#### Công cụ: GitHub Copilot + Claude Code + OpenAI Codex

File có hỗ trợ AI: 
- `idscore/capture/base.py`, `idscore/capture/pcap.py`, `idscore/capture/live.py`, `idscore/cli.py`, `main.py`, `idscore/parsers/application/dns.py`, `TEST/tc12_malformed_packet/gen_malformed.py`, `idscore/pipeline.py`, `idscore/utils/logger.py`
- Các script tạo test cho các testcase trong TEST/requirements2.
- Các file trong thư mục idscore/flow
- OpenAI Codex hỗ trợ tối ưu tra cứu ứng viên theo phía port trong `idscore/detection/repository.py`
  và kiểm thử thay đổi trong `TEST/requirements3/t06_indexer_update/indexer.py`.
- OpenAI Codex hỗ trợ tạo dữ liệu mẫu và kiểm tra thống kê severity trong `TEST/requirements4/t11_severity_statistics/gen_input.py` và `TEST/requirements4/t11_severity_statistics/check_statistics.py`.
- OpenAI Codex hỗ trợ tạo dữ liệu mẫu và kiểm tra xếp hạng Top-N trong `TEST/requirements4/t12_top_rules_and_addresses/gen_input.py` và `TEST/requirements4/t12_top_rules_and_addresses/check_rankings.py`.
- OpenAI Codex hỗ trợ tạo dữ liệu mẫu và kiểm tra thống kê giao thức và số alert theo giờ trong `TEST/requirements4/t13_protocol_time_statistics/gen_input.py` và `TEST/requirements4/t13_protocol_time_statistics/check_statistics.py`.


## Tài liệu liên quan sử dụng trong quá trình làm

https://minhtriet0502-note.notion.site/PLAN-3e5730cee68d80f785edfd92cd5a1f54
