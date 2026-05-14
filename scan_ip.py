from scapy.all import ARP, Ether, srp, get_if_list, get_if_addr
import psutil
import ipaddress
import socket
import threading
import tkinter as tk
from tkinter import ttk
import time

def get_active_network():
    # Lấy IP và netmask từ card mạng đang mở
    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == 2 and addr.address != "127.0.0.1":  # IPv4
                return interface, addr.address, addr.netmask
    return None, None, None

def scan_network(ip, netmask, iface):
    # Quét toàn bộ subnet
    network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
    arp = ARP(pdst=str(network))
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp

    result = srp(packet, timeout=2, iface=iface, verbose=0)[0]

    devices = []
    for sent, received in result:
        try:
            hostname = socket.gethostbyaddr(received.psrc)[0]
        except Exception:
            hostname = "Không rõ tên"
        devices.append({'ip': received.psrc, 'mac': received.hwsrc, 'name': hostname})
    return devices

# ------------------ GUI ------------------
def run_scan(tree, status_label, btn_scan):
    # Vô hiệu hóa nút quét trong lúc quét
    btn_scan.config(state="disabled")

    iface, ip, netmask = get_active_network()
    if not ip:
        status_label.config(text="Không tìm thấy card mạng đang mở.")
        btn_scan.config(state="normal")
        return
    status_label.config(text=f"Đang quét trên interface: {iface}, IP: {ip}, Netmask: {netmask}")

    start_time = time.time()
    devices = scan_network(ip, netmask, iface)
    end_time = time.time()
    elapsed = end_time - start_time

    # Xóa dữ liệu cũ trước khi thêm mới
    for item in tree.get_children():
        tree.delete(item)

    # Hiển thị kết quả với số thứ tự
    for idx, d in enumerate(devices, start=1):
        tree.insert("", tk.END, values=(idx, d['ip'], d['mac'], d['name']))

    status_label.config(text=f"Đã tìm thấy {len(devices)} thiết bị. Thời gian quét: {elapsed:.2f} giây")

    # Bật lại nút quét sau khi hoàn tất
    btn_scan.config(state="normal")

def show_gui():
    root = tk.Tk()
    root.title("Quét thiết bị trong LAN")

    # Thêm cột STT
    tree = ttk.Treeview(root, columns=("STT", "IP", "MAC", "Tên"), show="headings")
    for col in ("STT", "IP", "MAC", "Tên"):
        tree.heading(col, text=col)
        tree.column(col, width=150, anchor="center")
    tree.pack(expand=True, fill="both")

    status_label = tk.Label(root, text="Sẵn sàng quét")
    status_label.pack()

    btn_scan = tk.Button(root, text="Quét mạng",
                         command=lambda: threading.Thread(target=run_scan, args=(tree, status_label, btn_scan)).start())
    btn_scan.pack()

    btn_exit = tk.Button(root, text="Thoát", command=root.destroy)
    btn_exit.pack()

    root.mainloop()

if __name__ == "__main__":
    try:
        show_gui()
    except KeyboardInterrupt:
        print("Ứng dụng đã được dừng bằng Ctrl+C.")
