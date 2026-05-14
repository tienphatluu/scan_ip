from scapy.all import ARP, Ether, srp
import psutil
import ipaddress
import socket
import threading
import tkinter as tk
from tkinter import ttk
import time
import subprocess

def get_active_network():
    for interface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == 2 and addr.address != "127.0.0.1":  # IPv4
                return interface, addr.address, addr.netmask
    return None, None, None

def scan_network(ip, netmask, iface):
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

def set_ip_windows(ip, netmask):
    iface, _, _ = get_active_network()
    if iface:
        cmd = ["netsh", "interface", "ip", "set", "address",
               f"name={iface}", "static", ip, netmask]
        subprocess.run(cmd, shell=True)

# ------------------ GUI ------------------
def run_scan(tree, status_label, btn_scan):
    btn_scan.config(state="disabled")
    iface, ip, netmask = get_active_network()
    if not ip:
        status_label.config(text="Không tìm thấy card mạng đang mở.")
        btn_scan.config(state="normal")
        return

    status_label.config(text=f"Đang quét trên interface: {iface}, IP: {ip}, Netmask: {netmask}")
    start_time = time.time()
    devices = scan_network(ip, netmask, iface)
    elapsed = time.time() - start_time

    for item in tree.get_children():
        tree.delete(item)

    for idx, d in enumerate(devices, start=1):
        tree.insert("", tk.END, values=(idx, d['ip'], d['mac'], d['name']))

    status_label.config(text=f"Đã tìm thấy {len(devices)} thiết bị. Thời gian quét: {elapsed:.2f} giây")
    btn_scan.config(state="normal")

def change_ip(status_label, ip_entry, mask_entry):
    ip = ip_entry.get().strip()
    netmask = mask_entry.get().strip()

    if not ip or not netmask:
        status_label.config(text="Vui lòng nhập IP và Netmask mới.")
        return

    set_ip_windows(ip, netmask)
    iface_new, ip_new, mask_new = get_active_network()
    status_label.config(text=f"Đã đổi IP. Interface: {iface_new}, IP mới: {ip_new}, Netmask: {mask_new}")

def show_gui():
    root = tk.Tk()
    root.title("Quét & Đổi IP thiết bị mạng")

    # Bảng kết quả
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

    # Lấy IP hiện tại để tự động điền
    iface, ip_cur, mask_cur = get_active_network()

    tk.Label(root, text="IP mới:").pack()
    ip_entry = tk.Entry(root)
    ip_entry.insert(0, ip_cur if ip_cur else "")
    ip_entry.pack()

    tk.Label(root, text="Netmask mới:").pack()
    mask_entry = tk.Entry(root)
    mask_entry.insert(0, mask_cur if mask_cur else "")
    mask_entry.pack()

    btn_change = tk.Button(root, text="Thay đổi IP",
                           command=lambda: change_ip(status_label, ip_entry, mask_entry))
    btn_change.pack()

    btn_exit = tk.Button(root, text="Thoát", command=root.destroy)
    btn_exit.pack()

    root.mainloop()

if __name__ == "__main__":
    show_gui()
