---
title: "Echoes of Exfiltration"
ctf: "AJCCBC"
date: 2026-12-20
category: forensics
difficulty: medium
points: 0
flag_format: "AJCCBC{...}"
author: "Team"
---

# Echoes of Exfiltration

## Summary

Thử thách cung cấp file bắt gói tin `capture.pcap` chứa 11.088 gói DNS giả lập mạng nội bộ, trong đó máy `192.168.10.45` (MAC `00:50:56:b8:41:a2`) tuồn dữ liệu ra ngoài qua các subdomain của `telemetry.ns-edge-sync.com`. Cách giải là lọc đúng phiên `a7f2` trên Wireshark, xuất ra `a7f2.csv`, loại bỏ bản gửi trùng, giải mã Base32 rồi XOR từng chunk `i` với `SHA256(f"{seed}:{i}")` để khôi phục file `.tar.gz` chứa flag.

## Solution

### Step 1: Khảo sát giao thức và xác định máy nghi vấn trên Wireshark

Mở `capture.pcap` bằng Wireshark rồi vào **Statistics → Protocol Hierarchy** để kiểm tra nhanh thành phần giao thức:

![Wireshark Protocol Hierarchy Statistics](asset/img1.png)

- Toàn bộ **11.088 gói tin (100%)** đều là `Ethernet → IPv4 → UDP → DNS` (5.544 truy vấn và 5.544 phản hồi), không có giao thức khác như HTTP hay TCP.

Tiếp tục vào **Statistics → Conversations** và mở tab **IPv4**, sắp xếp giảm dần theo cột **Packets**:

![Wireshark IPv4 Conversations](asset/img2.png)

- Cặp `192.168.10.45 ↔ 192.168.10.2` nổi bật hẳn với **522 gói (62 kB)**, cao gấp đôi các máy trạm khác trong cùng dải mạng (~214–262 gói).

Chuyển sang tab **Ethernet** để đối chiếu địa chỉ MAC nguồn:

![Wireshark Ethernet Conversations](asset/img3.png)

- Xuất hiện **51 địa chỉ MAC** dù chỉ có **50 địa chỉ IPv4**. Trong đó MAC `00:50:56:b8:41:a2` đứng đầu bảng với **322 gói (41 kB)** và được gán riêng cho luồng bất thường trên `192.168.10.45` (tách biệt với MAC nền `00:50:56:b8:2d:a1`).

### Step 2: Lọc truy vấn DNS bất thường và phân tích phiên `a7f2`

Vì dữ liệu tuồn qua DNS thường tạo ra tên miền dài bất thường, áp dụng bộ lọc sau để giữ lại các truy vấn có độ dài tên miền lớn hơn 45 ký tự (loại bỏ lưu lượng phản hồi trùng lặp bằng `response == 0`):

```text
dns.flags.response == 0 && dns.qry.name.len > 45
```

![Wireshark Display Filter dns.qry.name.len > 45](asset/img4.png)

- Trong **204 gói hiển thị**, ngoài các truy vấn nội bộ `_ldap._tcp.Default-First-Site-Name...`, lộ ra gói khởi tạo **Frame 1005** (`a7f2.syn.c4f9a12b.05.telemetry.ns-edge-sync.com`) cùng các gói dữ liệu mã hóa gửi tới `telemetry.ns-edge-sync.com` (tất cả đều được phản hồi về `198.51.100.53`).

Mở chi tiết **Frame 1005** để đọc cấu trúc nhãn của gói mở phiên:

![Packet 1005 Details](asset/img5.png)

- Tên miền dài 47 ký tự, gồm 7 nhãn:
  - `a7f2`: mã phiên (session ID).
  - `syn`: gói bắt đầu phiên.
  - `c4f9a12b`: chuỗi hex 8 ký tự đóng vai trò seed tạo keystream.
  - `05`: tag 1 byte hex.
- Các gói dữ liệu thật có dạng `a7f2.<seq_4hex>.<base32_data>.<tag_1byte>.telemetry.ns-edge-sync.com`, chạy đủ từ `0000` đến `001a` (27 chunk; 6 chunk bị gửi lặp với payload giống hệt nhau, chỉ khác byte tag lệch nhau `^ 0xa5`).
- Các gói mồi nhiễu dùng session khác (`b704`, `b754`, `b338`, ...) hoặc tên miền gần giống (`ns-edge-synk.com`, `.org`, `.net`).

Lọc sạch để giữ lại duy nhất phiên thật `a7f2` trên đúng domain `ns-edge-sync.com`:

```text
dns.flags.response == 0 && dns.qry.name contains "a7f2." && dns.qry.name contains "ns-edge-sync.com"
```

![Filtered a7f2 DNS queries](asset/img6.png)

- Góc dưới phải hiển thị **Displayed: 34 (0.3%)** (gồm 1 gói `syn`, 27 chunk dữ liệu và 6 gói gửi trùng).
- Xuất dữ liệu bằng **File → Export Packet Dissections → As CSV...**, chọn **Packet Range → Displayed**, lưu thành `a7f2.csv`.

### Step 3: Ghép chunk, giải mã và trích xuất flag

Giải mã Base32 toàn bộ 27 chunk theo thứ tự `seq` (`0000..0019` mỗi chunk 20 byte, `001a` 12 byte, tổng cộng 532 byte). Qua kiểm tra entropy và quét KDF phổ biến từ seed `c4f9a12b`, phép XOR với `SHA256(f"{seed}:{i}")` lập tức tạo ra header GZIP hợp lệ (`1f 8b 08 00`). Tuy nhiên vì SHA-256 dài 32 byte còn mỗi chunk DNS chỉ dài 20 byte, keystream phải được tạo riêng theo **chỉ số chunk `i`** (`0..26`) thay vì lấy liên tục theo block 32 byte.

Chạy script Python hoàn chỉnh sau tại thư mục chứa `a7f2.csv` (chỉ dùng thư viện chuẩn của Python 3.14.3):

```python
import base64
import csv
import gzip
import hashlib
import io
import re
import tarfile

SYN_RE = re.compile(r"([0-9a-f]{4})\.syn\.([0-9a-f]+)\.[0-9a-f]{2}\.telemetry\.ns-edge-sync\.com")
DATA_RE = re.compile(r"([0-9a-f]{4})\.([0-9a-f]{4})\.([a-z2-7]+)\.[0-9a-f]{2}\.telemetry\.ns-edge-sync\.com")
FLAG_RE = re.compile(r"AJCCBC\{[^}]+\}")

session = None
seed = None
chunks = {}

with open("a7f2.csv", newline="", encoding="utf-8") as f:
    for row in csv.reader(f):
        line = " ".join(row)
        m_syn = SYN_RE.search(line)
        if m_syn:
            session, seed = m_syn.group(1), m_syn.group(2)
            continue

        m_dat = DATA_RE.search(line)
        if m_dat and m_dat.group(1) == session:
            seq = int(m_dat.group(2), 16)
            b32 = m_dat.group(3).upper()
            raw = base64.b32decode(b32 + "=" * (-len(b32) % 8))
            if seq in chunks:
                assert chunks[seq] == raw, f"Mismatch on duplicate seq {seq}"
            chunks[seq] = raw

assert session and seed and chunks, "Session not found"

# Decrypt each chunk i using SHA256(f"{seed}:{i}")
gz_data = b"".join(
    bytes(b ^ hashlib.sha256(f"{seed}:{i}".encode()).digest()[j] for j, b in enumerate(chunks[i]))
    for i in range(len(chunks))
)

tar_data = gzip.decompress(gz_data)
with tarfile.open(fileobj=io.BytesIO(tar_data), mode="r:") as tf:
    for m in tf.getmembers():
        if not m.isfile():
            continue
        content = tf.extractfile(m).read().decode("utf-8", "replace")
        match = FLAG_RE.search(content)
        if match:
            print(f"Session: {session}, Seed: {seed}, Chunks: {len(chunks)}, Payload: {len(gz_data)} bytes")
            print(f"Archive member: {m.name} ({m.size} bytes)")
            print(f"Flag: {match.group(0)}")
```

Kết quả chạy thực tế trên `a7f2.csv`:

```text
Session: a7f2, Seed: c4f9a12b, Chunks: 27, Payload: 532 bytes
Archive member: confidential_report.txt (526 bytes)
Flag: AJCCBC{dns_subd0m41n_c0v3rt_3xf1l-f346038e59d23622173734bc6312b5f9}
```

## Flag

```text
AJCCBC{dns_subd0m41n_c0v3rt_3xf1l-f346038e59d23622173734bc6312b5f9}
```

## Tools & Lessons Learned

- **Công cụ:** Wireshark (phân tích thống kê giao thức, hội thoại IPv4/Ethernet, lọc hiển thị và xuất CSV), Python `3.14.3` (thư viện chuẩn `base64`, `csv`, `gzip`, `hashlib`, `io`, `re`, `tarfile`).
- **Bài học chính:** Trong DNS exfiltration gửi xáo trộn theo chunk, khi khóa băm `SHA256(seed:i)` chỉ giải mã đúng phần đầu file (header GZIP) rồi lỗi giữa chừng, cần kiểm tra khả năng keystream được sinh lại độc lập theo từng chunk (20 byte/chunk) thay vì theo độ dài digest 32 byte.
