# TC12. Top-N SID, classtype và IP hai đầu

## Mục tiêu

Kiểm tra bốn bảng xếp hạng của `generate_report()` trên alert đã lưu trong SQLite. Mỗi nhóm alert đóng góp một đơn vị. Thứ hạng giảm dần theo số nhóm. Khi đồng hạng, SID tăng theo giá trị số, còn classtype và địa chỉ IP tăng theo thứ tự chuỗi. Mỗi bảng trả về tối đa `top_n` mục và chỉ xếp hạng classtype có giá trị.

## Tạo đầu vào

[`gen_input.py`](gen_input.py) tạo chín nhóm alert trong [`input.jsonl`](input.jsonl). Mốc `t0 = 1794700800.0` tương ứng `2026-11-15T00:00:00Z`. Cả hai báo cáo dùng khoảng `[t0, t0+20)`. Bảng dưới ghi phần cuối của IP nguồn `192.0.2.x` và IP đích `198.51.100.x`.

| Nhóm | `first_seen - t0` (giây) | SID | Classtype | Đuôi IP nguồn | Đuôi IP đích | `count` |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| 1 | 1 | 4120003 | `policy-violation` | 3 | 54 | 1 |
| 2 | 2 | 4120002 | `misc-activity` | 20 | 60 | 1 |
| 3 | 3 | 4120003 | `policy-violation` | 20 | 53 | 1 |
| 4 | 4 | 412001 | `attempted-recon` | 10 | 54 | 1 |
| 5 | 5 | 4120002 | `misc-activity` | 3 | 60 | 1 |
| 6 | 6 | 4120004 | `null` | 2 | 52 | 9 |
| 7 | 7 | 412001 | `attempted-recon` | 10 | 60 | 1 |
| 8 | 8 | 4120002 | `misc-activity` | 20 | 53 | 1 |
| 9 | 20 | 412001 | `attempted-recon` | 10 | 53 | 1 |

Nhóm 6 có `count = 9` và đóng góp một đơn vị cho SID và hai IP. Classtype `null` của nhóm này bị bỏ qua. Nhóm 9 bắt đầu đúng biên cuối nên nằm ngoài báo cáo.

Tạo lại đầu vào từ thư mục gốc dự án.

```bash
D=TEST/requirements4/t12_top_rules_and_addresses
python "$D/gen_input.py"
```

## Chạy kiểm tra

```bash
set -o pipefail
D=TEST/requirements4/t12_top_rules_and_addresses
PYTHONPATH=. python "$D/check_rankings.py" | tee "$D/check_log.txt"
```

[`check_rankings.py`](check_rankings.py) lưu fixture qua `AlertRepository.save()` vào SQLite tạm và mở lại kho ở chế độ chỉ đọc. Script gọi `generate_report()` với `top_n = 2` để kiểm tra giới hạn tại ngưỡng có hai mục đồng hạng và `top_n = 4` để kiểm tra thứ tự đầy đủ. Phép so sánh kiểm tra cả thứ tự lẫn số nhóm của từng mục.

## Kết quả

| Bảng | Top 4 theo thứ tự, kèm số nhóm | Top 2 |
| --- | --- | --- |
| SID | `4120002` (3), `412001` (2), `4120003` (2), `4120004` (1) | `4120002` (3), `412001` (2) |
| Classtype | `misc-activity` (3), `attempted-recon` (2), `policy-violation` (2) | `misc-activity` (3), `attempted-recon` (2) |
| IP nguồn | `192.0.2.20` (3), `192.0.2.10` (2), `192.0.2.3` (2), `192.0.2.2` (1) | `192.0.2.20` (3), `192.0.2.10` (2) |
| IP đích | `198.51.100.60` (3), `198.51.100.53` (2), `198.51.100.54` (2), `198.51.100.52` (1) | `198.51.100.60` (3), `198.51.100.53` (2) |

Cả tám phép kiểm tra đều đạt. Ở Top 2, SID `412001` xếp trên `4120003` theo giá trị số và `192.0.2.10` xếp trên `192.0.2.3` theo thứ tự chuỗi. Ở Top 4, bảng classtype trả về ba mục có giá trị. [Kết quả thực tế](ranking_results.json) · [Log kiểm tra](check_log.txt)
