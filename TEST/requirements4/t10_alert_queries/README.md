# TC10. Truy vấn alert theo thời gian và các bộ lọc

## Mục tiêu

1. `AlertRepository.query()` chọn alert theo `first_seen` với khoảng `[from_time, to_time)`.
2. Có thể kết hợp khoảng thời gian với severity, SID, IP nguồn và IP đích. Khi kết hợp toàn bộ, mỗi hàng phải thỏa tất cả điều kiện.
3. Kết quả sắp theo `first_seen`, rồi theo `alert_id` khi trùng mốc. Truy vấn không khớp trả danh sách rỗng.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo tám bản ghi Alert trong [`input.jsonl`](input.jsonl). Mốc `t0` là `1794700800.0` tương ứng `2026-11-15T00:00:00Z`. Các phép truy vấn dùng khoảng `[t0+10, t0+20)`. Điều kiện thử là severity `HIGH`, SID `4100001`, nguồn `192.0.2.1` và đích `198.51.100.53`.

| ID rút gọn | `first_seen - t0` | Khác biệt so với điều kiện thử |
| --- | ---: | --- |
| 1 | 9 giây | Mở trước khoảng nhưng `last_seen` ở giây 19 |
| 2 | 10 giây | Đúng biên đầu, thỏa mọi bộ lọc |
| 3 | 12 giây | SID `4100002` |
| 4 | 13 giây | Severity `MEDIUM` |
| 5 | 15 giây | IP nguồn `192.0.2.2` |
| 6 | 15 giây | Thỏa mọi bộ lọc, trùng mốc với ID 5 |
| 7 | 16 giây | IP đích `198.51.100.54` |
| 8 | 20 giây | Đúng biên cuối, thỏa các bộ lọc ngoài thời gian |

ID rút gọn là số ở cuối `alert_id` trong fixture. Tạo lại đầu vào từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t10_alert_queries
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t10_alert_queries
PYTHONPATH=. python "$D/check_queries.py" | tee "$D/check_log.txt"
```

[`check_queries.py`](check_queries.py) ghi dữ liệu ngược thứ tự vào SQLite trong thư mục tạm, đóng kết nối ghi rồi mở lại ở chế độ chỉ đọc. Script gọi `query()` cho từng tổ hợp, so sánh cả nội dung lẫn thứ tự của các hàng với fixture và xuất điều kiện cùng ID đầy đủ vào `query_results.jsonl`.

## Kết quả

| Truy vấn | ID trả về theo thứ tự | Số hàng |
| --- | --- | ---: |
| Chỉ khoảng thời gian | 2, 3, 4, 5, 6, 7 | 6 |
| Thời gian và severity | 2, 3, 5, 6, 7 | 5 |
| Thời gian và SID | 2, 4, 5, 6, 7 | 5 |
| Thời gian và IP nguồn | 2, 3, 4, 6, 7 | 5 |
| Thời gian và IP đích | 2, 3, 4, 5, 6 | 5 |
| Kết hợp mọi bộ lọc | 2, 6 | 2 |
| Thời gian và SID không tồn tại | Rỗng | 0 |

Truy vấn giữ ID 2 tại biên đầu, loại ID 8 tại biên cuối và loại ID 1 dù `last_seen` nằm trong khoảng. Với cùng `first_seen`, ID 5 đứng trước ID 6 khi cả hai đều thỏa điều kiện. Script thoát mã `0` và in `TC10 alert queries: PASS`. [Kết quả truy vấn](query_results.jsonl) · [Log kiểm tra](check_log.txt)
