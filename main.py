import subprocess
import sys
import os


def run_gui():
    """Launch the GUI script as a subprocess using the same Python executable."""
    script = os.path.join(os.path.dirname(__file__), "aes_gui.py")
    try:
        subprocess.run([sys.executable, script], check=True)
    except FileNotFoundError:
        print(f"GUI script not found: {script}")
    except subprocess.CalledProcessError as e:
        print(f"GUI exited with non-zero status: {e.returncode}")


def main():
    """Interactive main menu. Loops until the user chooses to exit."""
    try:
        while True:
            print("\n=== AES & BLAKE3 Integrated Project ===")
            print("1. Launch GUI")
            print("2. Exit")
            choice = input("Enter your choice (1/2): ").strip()
            if choice == "1":
                run_gui()
            elif choice == "2":
                print("Exiting.")
                break
            else:
                print("Invalid choice. Please enter 1 or 2.")
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")


if __name__ == "__main__":
    main()
