# TC11. Thống kê tổng alert và phân bố severity

## Mục tiêu

Kiểm tra `generate_report()` trên alert đã lưu trong SQLite. `total_alerts` là số nhóm alert, `total_count` là tổng số Detection Event mà các nhóm đại diện. Mỗi nhóm đóng góp một đơn vị vào `severity_counts` của mức tương ứng. Báo cáo giữ đủ bốn mức severity, kể cả với khoảng thời gian rỗng.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo sáu bản ghi nhóm alert trong [`input.jsonl`](input.jsonl). Mốc `t0 = 1794700800.0` tương ứng `2026-11-15T00:00:00Z`. Báo cáo chính dùng khoảng `[t0, t0+10)`. Các mốc dưới đây tính bằng giây so với `t0`.

| Nhóm | `first_seen` | `last_seen` | Severity | `count` | Trong báo cáo chính |
| --- | ---: | ---: | --- | ---: | --- |
| 1 | -5 | 3 | HIGH | 7 | Không, nhóm mở trước khoảng |
| 2 | 0 | 4 | HIGH | 4 | Có, đúng biên đầu |
| 3 | 2 | 2 | HIGH | 1 | Có |
| 4 | 6 | 8 | MEDIUM | 3 | Có |
| 5 | 9 | 12 | LOW | 2 | Có, nhóm mở trong khoảng |
| 6 | 10 | 18 | CRITICAL | 9 | Không, đúng biên cuối |

Tạo lại dữ liệu từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t11_severity_statistics
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t11_severity_statistics
PYTHONPATH=. python "$D/check_statistics.py" | tee "$D/check_log.txt"
```

[`check_statistics.py`](check_statistics.py) ghi fixture qua `AlertRepository.save()` vào SQLite tạm, đóng kết nối ghi rồi mở lại kho ở chế độ chỉ đọc. Script gọi `generate_report()` cho khoảng chính và khoảng rỗng `[t0+30, t0+40)`, sau đó so sánh ba trường thống kê với số liệu tính trước từ bảng trên.

## Kết quả

| Khoảng | `total_alerts` | `total_count` | CRITICAL | HIGH | MEDIUM | LOW |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `[t0, t0+10)` | 4 | 10 | 0 | 2 | 1 | 1 |
| `[t0+30, t0+40)` | 0 | 0 | 0 | 0 | 0 | 0 |

Trong khoảng chính, bốn nhóm có tổng `count = 4 + 1 + 3 + 2 = 10`. Hai nhóm `HIGH` đại diện cho năm Detection Event và đóng góp hai đơn vị vào phân bố severity. Cả hai khoảng đều đạt. [Số liệu thực tế](statistics_results.json) · [Log kiểm tra](check_log.txt)
