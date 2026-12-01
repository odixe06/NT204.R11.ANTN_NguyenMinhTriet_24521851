# Testcase bài 4. Alert và Report

Mỗi testcase có README riêng với dữ liệu mẫu, cách tạo hoặc tái sử dụng đầu vào, lệnh chạy và kết quả mong đợi. Các ca dùng PCAP đều đọc file cục bộ. Các ca còn lại dùng dữ liệu tổng hợp để kiểm tra Alert Manager, SQLite hoặc Report. Cả 14 kết quả đã lưu đều đạt.

## Chạy lại

Chạy từ thư mục gốc dự án trong môi trường Python 3.12 đã cài `requirements.txt`. Có thể dùng đầu vào đã lưu hoặc tạo lại theo README của testcase. TC02, TC04, TC05 và TC07 dùng PCAP của TC01. Mỗi lượt kiểm tra dùng kho SQLite tạm, còn script có thể cập nhật các file bằng chứng trong thư mục testcase. UUID được sinh mới ở các lượt chạy qua Alert Manager.

Ví dụ chạy TC14 và lưu log kiểm tra.

```bash
set -o pipefail
D=TEST/requirements4/t14_report_outputs
python "$D/gen_input.py"
PYTHONPATH=. python "$D/check_reports.py" | tee "$D/check_log.txt"
```

## Hướng dẫn và bằng chứng

| Ca | Nội dung đã kiểm tra | Hướng dẫn | Bằng chứng |
| --- | --- | --- | --- |
| TC01 | Detection hợp lệ tạo alert đủ trường, ID duy nhất và `count = 1` | [README](t01_alert_creation/README.md) | [Alert](t01_alert_creation/alerts.jsonl) · [Log](t01_alert_creation/check_log.txt) |
| TC02 | Mapping priority tùy chỉnh và fallback cho priority thiếu hoặc ngoài mapping | [README](t02_severity_mapping/README.md) | [Alert](t02_severity_mapping/alerts.jsonl) · [Log](t02_severity_mapping/check_log.txt) |
| TC03 | Detection không hợp lệ bị từ chối kèm lý do, detection hợp lệ kế tiếp vẫn được lưu | [README](t03_invalid_detection/README.md) | [Alert](t03_invalid_detection/alerts.jsonl) · [Log](t03_invalid_detection/check_log.txt) |
| TC04 | Lọc severity dưới ngưỡng, giữ alert bằng hoặc trên ngưỡng | [README](t04_severity_filter/README.md) | [Alert](t04_severity_filter/alerts.jsonl) · [Log](t04_severity_filter/check_log.txt) |
| TC05 | SID bị suppression vắng trong kho, SID còn lại được lưu | [README](t05_sid_suppression/README.md) | [Alert](t05_sid_suppression/alerts.jsonl) · [Log](t05_sid_suppression/check_log.txt) |
| TC06 | Detection khác khóa tạo nhóm riêng | [README](t06_distinct_alert_groups/README.md) | [Alert](t06_distinct_alert_groups/alerts.jsonl) · [Log](t06_distinct_alert_groups/check_log.txt) |
| TC07 | Detection trong cửa sổ giữ cùng ID và cập nhật `count`, `last_seen` | [README](t07_repeat_aggregation/README.md) | [Alert](t07_repeat_aggregation/alerts.jsonl) · [Log](t07_repeat_aggregation/check_log.txt) |
| TC08 | Detection tại hoặc sau biên cuối cửa sổ mở nhóm mới | [README](t08_aggregation_expiry/README.md) | [Alert](t08_aggregation_expiry/alerts.jsonl) · [Log](t08_aggregation_expiry/check_log.txt) |
| TC09 | Đóng rồi mở lại SQLite, các trường của alert được giữ đủ | [README](t09_repository_round_trip/README.md) | [Alert](t09_repository_round_trip/alerts.jsonl) · [Log](t09_repository_round_trip/check_log.txt) |
| TC10 | Truy vấn đúng biên thời gian và kết hợp được severity, SID, IP nguồn và IP đích | [README](t10_alert_queries/README.md) | [Kết quả](t10_alert_queries/query_results.jsonl) · [Log](t10_alert_queries/check_log.txt) |
| TC11 | Tổng nhóm, tổng `count` và phân bố severity đúng cho khoảng có dữ liệu và khoảng rỗng | [README](t11_severity_statistics/README.md) | [Kết quả](t11_severity_statistics/statistics_results.json) · [Log](t11_severity_statistics/check_log.txt) |
| TC12 | Top-N SID, classtype, IP nguồn và IP đích đúng khi đồng hạng | [README](t12_top_rules_and_addresses/README.md) | [Kết quả](t12_top_rules_and_addresses/ranking_results.json) · [Log](t12_top_rules_and_addresses/check_log.txt) |
| TC13 | Thống kê transport, application protocol và số nhóm theo giờ UTC | [README](t13_protocol_time_statistics/README.md) | [Kết quả](t13_protocol_time_statistics/statistics_results.json) · [Log](t13_protocol_time_statistics/check_log.txt) |
| TC14 | Text và JSON nhất quán cho khoảng có dữ liệu và khoảng rỗng | [README](t14_report_outputs/README.md) | [Text](t14_report_outputs/populated_report.txt) · [JSON](t14_report_outputs/populated_report.json) · [Log](t14_report_outputs/check_log.txt) |
