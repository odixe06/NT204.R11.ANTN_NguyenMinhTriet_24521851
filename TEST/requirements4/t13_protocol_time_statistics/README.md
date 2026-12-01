# TC13. Thống kê giao thức và số alert theo giờ UTC

## Mục tiêu

Kiểm tra ba thống kê từ `generate_report()` trên alert đã lưu trong SQLite. Transport và application protocol có phân bố riêng. Giá trị thiếu được tính vào `UNKNOWN`, cùng nhóm với giá trị `UNKNOWN` đã lưu. Thống kê theo giờ dùng `first_seen` để chọn mốc đầu giờ UTC và đếm một đơn vị cho mỗi nhóm alert.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo tám nhóm alert trong [`input.jsonl`](input.jsonl). Mốc `t0 = 1794700800.0` là `2026-11-15T00:00:00Z`. Báo cáo dùng khoảng `[t0-2, t0+7201)`. Hai cột thời gian dưới đây tính bằng giây so với `t0`.

| Nhóm | `first_seen` | `last_seen` | Transport | Application | `count` | Trong báo cáo |
| --- | ---: | ---: | --- | --- | ---: | --- |
| 1 | -3 | -3 | `TCP` | `HTTP` | 1 | Không |
| 2 | -1 | 2 | `TCP` | `HTTP` | 4 | Có |
| 3 | 0 | 0 | `UDP` | `DNS` | 1 | Có |
| 4 | 1 | 1 | `TCP` | `DNS` | 1 | Có |
| 5 | 3599 | 3599 | `""` | `null` | 1 | Có |
| 6 | 7200 | 7200 | `UDP` | `UNKNOWN` | 1 | Có |
| 7 | 7200.5 | 7200.5 | `TCP` | `TLS` | 1 | Có |
| 8 | 7201 | 7201 | `UDP` | `DNS` | 1 | Không |

Nhóm 2 bắt đầu trước nửa đêm và kết thúc sau nửa đêm. Nhóm này có `count = 4` và đóng góp một đơn vị vào giờ 23:00 UTC của ngày trước. Nhóm 5 có cả hai giao thức bị thiếu. Nhóm 8 bắt đầu đúng biên cuối của báo cáo.

Tạo lại dữ liệu từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t13_protocol_time_statistics
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t13_protocol_time_statistics
TZ=Asia/Kolkata PYTHONPATH=. python "$D/check_statistics.py" | tee "$D/check_log.txt"
```

[`check_statistics.py`](check_statistics.py) lưu fixture qua `AlertRepository.save()` vào SQLite tạm, mở lại kho ở chế độ chỉ đọc rồi gọi `generate_report()`. Script đối chiếu chính xác từng khóa và số nhóm trong ba thống kê. Lệnh chạy đặt múi giờ cục bộ của tiến trình thành `Asia/Kolkata` (UTC+05:30) để kiểm tra kết quả vẫn theo mốc đầu giờ UTC.

## Kết quả

| Thống kê | Số nhóm theo giao thức |
| --- | --- |
| Transport | `TCP` 3, `UDP` 2, `UNKNOWN` 1 |
| Application | `DNS` 2, `HTTP` 1, `TLS` 1, `UNKNOWN` 2 |

| Mốc đầu giờ UTC | Unix timestamp | Số nhóm |
| --- | ---: | ---: |
| `2026-11-14 23:00` | `1794697200` | 1 |
| `2026-11-15 00:00` | `1794700800` | 3 |
| `2026-11-15 02:00` | `1794708000` | 2 |

Giờ 01:00 UTC không xuất hiện vì không có nhóm nào bắt đầu trong giờ đó. Cả ba phép kiểm tra đều đạt. [Kết quả thực tế](statistics_results.json) · [Log kiểm tra](check_log.txt)
