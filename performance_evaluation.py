import os
import time
import math
import psutil
import tracemalloc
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

def evaluate_performance(file_path, key_size_bits=256):
    key_size_bytes = key_size_bits // 8
    with open(file_path, "rb") as f:
        data = f.read()

    # --- Traditional AES ---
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

    # --- Output ---
    print(f"Traditional AES Key (hex): {random_key.hex()}")
    print(f"BLAKE3-derived AES Key (hex): {blake3_key.hex()}\n")
    print(f"{'Metric':<25}{'Traditional AES':<30}{'BLAKE3-derived AES':<30}")
    print(f"{'-'*85}")
    print(f"{'Entropy (bits/byte)':<25}{entropy_trad:.2f}{'':<22}{entropy_blake3:.2f}")
    print(f"{'Enc Latency (ms)':<25}{enc_lat_trad:.3f}{'':<22}{enc_lat_b3:.3f}")
    print(f"{'Dec Latency (ms)':<25}{dec_lat_trad:.3f}{'':<22}{dec_lat_b3:.3f}")
    print(f"{'CPU Usage (s)':<25}{cpu_trad:.6f}{'':<22}{cpu_b3:.6f}")
    print(f"{'Mem Usage (MB)':<25}{mem_trad:.3f}{'':<22}{mem_b3:.3f}")
    print(f"{'Peak Mem (MB)':<25}{peak_mem_trad:.3f}{'':<22}{peak_mem_b3:.3f}")
    print(f"{'Decryption OK?':<25}{str(pt_trad==data):<30}{str(pt_b3==data):<30}")
    print("\n=== Which algorithm is better to use? ===")
    if entropy_blake3 > entropy_trad and enc_lat_b3 <= enc_lat_trad:
        print("BLAKE3-derived AES key is better to use (higher entropy, comparable or better encryption latency).")
    elif entropy_trad > entropy_blake3 and enc_lat_trad <= enc_lat_b3:
        print("Traditional AES key is better to use (higher entropy, comparable or better encryption latency).")
    elif enc_lat_b3 < enc_lat_trad:
        print("BLAKE3-derived AES key is better to use (better encryption latency).")
    elif enc_lat_trad < enc_lat_b3:
        print("Traditional AES key is better to use (better encryption latency).")
    else:
        print("Both methods perform similarly. Either can be used.")

if __name__ == "__main__":
    while True:
        file_path = input("Enter the path to the file to evaluate: ").strip()
        if os.path.isfile(file_path):
            break
        print(f"Error: File not found: {file_path}")
        continue

    while True:
        try:
            key_size = int(input("Enter AES key size in bits (128/192/256): ").strip())
            if key_size in [128, 192, 256]:
                break
            print("Error: Key size must be 128, 192, or 256 bits")
        except ValueError:
            print("Error: Please enter a valid number")
            continue

    evaluate_performance(file_path, key_size)
