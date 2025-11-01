
import os
import time
import math
import psutil
import tracemalloc
from tkinter import Tk, Label, Entry, Button, Radiobutton, IntVar, scrolledtext, Frame, filedialog, messagebox
from collections import Counter
from traditional_aes import generate_aes_key as generate_trad_key, encrypt_aes as encrypt_trad, decrypt_aes as decrypt_trad
from blake3_aes import derive_blake3_key, encrypt_aes as encrypt_b3, decrypt_aes as decrypt_b3

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counter = Counter(data)
    total = len(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counter.values())
    return entropy  # bits/byte

def select_file():
    file_path = filedialog.askopenfilename()
    if file_path:
        file_entry.delete(0, "end")
        file_entry.insert(0, file_path)

def run_comparison():
    key_size_bits = key_size_var.get()
    key_size_bytes = key_size_bits // 8
    file_path = file_entry.get()
    output_text.delete("1.0", "end")

    if not file_path or not os.path.isfile(file_path):
        messagebox.showerror("Error", "Please select a valid file.")
        return

    with open(file_path, "rb") as f:
        data = f.read()

    # --- Key selection logic ---
    if key_source_var.get() == 1:
        user_key = user_key_entry.get().strip()
        if not user_key:
            messagebox.showerror("Input Error", "Please enter a key or password.")
            return
        # Use user input as bytes (hex or utf-8)
        try:
            if all(c in "0123456789abcdefABCDEF" for c in user_key) and len(user_key) == key_size_bytes * 2:
                random_key = bytes.fromhex(user_key)
            else:
                random_key = user_key.encode("utf-8")
                if len(random_key) < key_size_bytes:
                    random_key = random_key.ljust(key_size_bytes, b'\0')
                else:
                    random_key = random_key[:key_size_bytes]
        except Exception as e:
            messagebox.showerror("Input Error", f"Invalid key: {e}")
            return
    else:
        random_key = generate_trad_key(key_size_bytes)
    entropy_trad = calculate_entropy(random_key)
    process = psutil.Process(os.getpid())
    cpu_start = process.cpu_times().user
    mem_start = process.memory_info().rss / (1024 * 1024)
    tracemalloc.start()
    start = time.time()
    iv_trad, ct_trad = encrypt_trad(random_key, data)
    enc_lat_trad = (time.time() - start) * 1000
    start = time.time()
    pt_trad = decrypt_trad(random_key, iv_trad, ct_trad)
    dec_lat_trad = (time.time() - start) * 1000
    cpu_end = process.cpu_times().user
    mem_end = process.memory_info().rss / (1024 * 1024)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    cpu_trad = cpu_end - cpu_start
    mem_trad = mem_end - mem_start
    peak_mem_trad = peak / (1024 * 1024)

    # --- BLAKE3-derived AES ---
    blake3_key = derive_blake3_key(random_key, key_size_bytes)
    entropy_blake3 = calculate_entropy(blake3_key)
    process = psutil.Process(os.getpid())
    cpu_start = process.cpu_times().user
    mem_start = process.memory_info().rss / (1024 * 1024)
    tracemalloc.start()
    start = time.time()
    iv_b3, ct_b3 = encrypt_b3(blake3_key, data)
    enc_lat_b3 = (time.time() - start) * 1000
    start = time.time()
    pt_b3 = decrypt_b3(blake3_key, iv_b3, ct_b3)
    dec_lat_b3 = (time.time() - start) * 1000
    cpu_end = process.cpu_times().user
    mem_end = process.memory_info().rss / (1024 * 1024)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    cpu_b3 = cpu_end - cpu_start
    mem_b3 = mem_end - mem_start
    peak_mem_b3 = peak / (1024 * 1024)

    # --- Display Keys ---
    output_text.insert("end", f"Traditional AES Key (hex): {random_key.hex()}\n")
    output_text.insert("end", f"BLAKE3-derived AES Key (hex): {blake3_key.hex()}\n\n")

    # --- Output Side-by-Side ---
    output_text.insert("end", f"{'Metric':<25}{'Traditional AES':<30}{'BLAKE3-derived AES':<30}\n")
    output_text.insert("end", f"{'-'*85}\n")
    output_text.insert("end", f"{'Entropy (bits/byte)':<25}{entropy_trad:.2f}{'':<22}{entropy_blake3:.2f}\n")
    output_text.insert("end", f"{'Enc Latency (ms)':<25}{enc_lat_trad:.3f}{'':<22}{enc_lat_b3:.3f}\n")
    output_text.insert("end", f"{'Dec Latency (ms)':<25}{dec_lat_trad:.3f}{'':<22}{dec_lat_b3:.3f}\n")
    output_text.insert("end", f"{'CPU Usage (s)':<25}{cpu_trad:.6f}{'':<22}{cpu_b3:.6f}\n")
    output_text.insert("end", f"{'Mem Usage (MB)':<25}{mem_trad:.3f}{'':<22}{mem_b3:.3f}\n")
    output_text.insert("end", f"{'Peak Mem (MB)':<25}{peak_mem_trad:.3f}{'':<22}{peak_mem_b3:.3f}\n")
    output_text.insert("end", f"{'Decryption OK?':<25}{str(pt_trad==data):<30}{str(pt_b3==data):<30}\n")

    # --- Recommendation: always show after the comparison table ---
    output_text.insert("end", "\n=== Which algorithm is better to use? ===\n")
    try:
        recommendation = ""
        if entropy_blake3 > entropy_trad and enc_lat_b3 <= enc_lat_trad:
            recommendation = "BLAKE3-derived AES key is better to use (higher entropy, comparable or better encryption latency)."
        elif entropy_trad > entropy_blake3 and enc_lat_trad <= enc_lat_b3:
            recommendation = "Traditional AES key is better to use (higher entropy, comparable or better encryption latency)."
        elif enc_lat_b3 < enc_lat_trad:
            recommendation = "BLAKE3-derived AES key is better to use (better encryption latency)."
        elif enc_lat_trad < enc_lat_b3:
            recommendation = "Traditional AES key is better to use (better encryption latency)."
        else:
            recommendation = "Both methods perform similarly. Either can be used."
        output_text.insert("end", f"{recommendation}\n")
    except Exception as e:
        output_text.insert("end", f"[Recommendation Error: {e}]\n")

    # Save encrypted file (for BLAKE3 by default) as .txt
    save_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
    if save_path:
        with open(save_path, "wb") as f:
            f.write(iv_b3 + ct_b3)
        output_text.insert("end", f"Encrypted file (BLAKE3) saved: {save_path}\n")

def save_output_to_txt():
    output_content = output_text.get("1.0", "end").strip()
    if not output_content:
        messagebox.showinfo("No Output", "There is no output to save.")
        return
    file_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
    if file_path:
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(output_content)
        messagebox.showinfo("Saved", f"Output saved to: {file_path}")

 # GUI setup
root = Tk()

# --- Key Source Option ---
key_source_var = IntVar(value=0)
Frame(root).pack()  # Spacer
Label(root, text="Key Source:").pack()
key_source_frame = Frame(root)
key_source_frame.pack()
Radiobutton(key_source_frame, text="System Generated", variable=key_source_var, value=0).pack(side="left")
Radiobutton(key_source_frame, text="User Input", variable=key_source_var, value=1).pack(side="left")
user_key_entry = Entry(key_source_frame, width=40)
user_key_entry.pack(side="left")
user_key_entry.config(state="disabled")

def on_key_source_change(*args):
    if key_source_var.get() == 1:
        user_key_entry.config(state="normal")
    else:
        user_key_entry.delete(0, "end")
        user_key_entry.config(state="disabled")
key_source_var.trace_add("write", on_key_source_change)
root.title("AES/BLAKE3-AES File Encryption GUI")
root.geometry("650x550")

Label(root, text="Select File:").pack()
file_frame = Frame(root)
file_frame.pack()
file_entry = Entry(file_frame, width=50)
file_entry.pack(side="left")
Button(file_frame, text="Browse", command=select_file).pack(side="left")

Label(root, text="AES Key Size:").pack()
key_size_var = IntVar(value=256)
key_size_frame = Frame(root)
key_size_frame.pack()
Radiobutton(key_size_frame, text="128", variable=key_size_var, value=128).pack(side="left")
Radiobutton(key_size_frame, text="192", variable=key_size_var, value=192).pack(side="left")
Radiobutton(key_size_frame, text="256", variable=key_size_var, value=256).pack(side="left")

Button(root, text="Encrypt & Evaluate", command=run_comparison).pack(pady=10)
Button(root, text="Save Output as .txt", command=save_output_to_txt).pack(pady=2)

Label(root, text="Output:").pack()
output_text = scrolledtext.ScrolledText(root, width=75, height=18)
output_text.pack()

root.mainloop()
