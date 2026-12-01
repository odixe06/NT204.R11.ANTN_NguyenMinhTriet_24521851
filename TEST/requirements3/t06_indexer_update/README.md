# T06 sau khi tách chỉ mục theo phía port

Test dùng lại cấu hình và bộ rule của [T06 ban đầu](../t06_indexer/).

- TCP `40000 → 80` giữ rule đích 80 và loại rule đích trong range `1024:65535`.
- TCP `80 → 40000` giữ rule đích trong range và loại rule đích 80.
- Rule hai chiều dùng port 80 có mặt trong cả hai kết quả.
- Các trường hợp TCP đích 5000, UDP và event thiếu transport dùng kỳ vọng như T06 ban đầu.

Chạy từ thư mục gốc dự án.

```bash
PYTHONPATH=. python3 TEST/requirements3/t06_indexer_update/indexer.py
```

Xem [kết quả kiểm thử](run_log.txt).
