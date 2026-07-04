# VAMDC Extension — Hướng dẫn cài đặt

## Cài đặt vào Chrome

1. Mở Chrome, vào: `chrome://extensions/`
2. Bật **Developer mode** (góc trên phải)
3. Click **Load unpacked**
4. Chọn thư mục `vamdc-extension`
5. Extension đã sẵn sàng! Icon sẽ xuất hiện trên thanh công cụ

## Cách dùng

- **Click icon VAMDC** → Dán link bất kỳ để check
- **⚡ Check trang đang xem ngay** → Check URL của trang hiện tại
- **Chuột phải vào link** → "VAMDC: Check link này"

## Cấu hình API

Mặc định extension kết nối tới `http://localhost:8000`.
Nếu server chạy ở địa chỉ khác, đổi trong ô cấu hình phía dưới popup.

## Lưu ý

- Extension cần server VAMDC đang chạy (`python start_api.py`)
- Dữ liệu không gửi ra ngoài — chỉ gửi tới server local của bạn
