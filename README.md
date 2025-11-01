# AES Encryption with BLAKE3 Key Derivation

This project implements an enhanced AES encryption system that uses BLAKE3 hash function for key derivation. It provides a graphical user interface for file encryption and decryption operations.

## Features

- GUI-based interface for easy file encryption/decryption
- Support for multiple AES key sizes (128, 192, 256 bits)
- Option to use system-generated keys or user-provided passwords
- Real-time entropy analysis of encryption keys
- Secure key derivation using BLAKE3 hash function

## Requirements

- Python 3.x
- Required Python packages:
  - `cryptography` - For AES encryption operations
  - `blake3` - For BLAKE3 hash function
  - `psutil` - For system resource monitoring
  - `tkinter` - For the graphical user interface (usually comes with Python)

## Installation

1. Clone the repository:
```bash
git clone https://github.com/Onkar-K-Mane/using_blake3_hash_as_aes_key.git
cd using_blake3_hash_as_aes_key
```

2. Set up a Python virtual environment (recommended):
```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

3. Install required packages:
```bash
pip install cryptography blake3 psutil
```

## Usage

1. Run the main script:
```bash
python main.py
```

2. Choose option 1 to launch the GUI

3. In the GUI:
   - Select a file to encrypt
   - Choose the AES key size (128/192/256 bits)
   - Select between system-generated key or user-provided password
   - Click "Encrypt & Evaluate" to process the file
   - Save the encrypted file and output analysis

## File Structure

- `main.py` - Main entry point with menu interface
- `aes_gui.py` - GUI implementation for encryption/decryption
- `traditional_aes.py` - Traditional AES implementation
- `blake3_aes.py` - BLAKE3-enhanced AES implementation

## Security Considerations

- The system supports standard AES key sizes (128, 192, and 256 bits)
- BLAKE3 hash function is used for secure key derivation
- User-provided passwords are properly padded/truncated to match the required key size

## Author

Onkar K. Mane