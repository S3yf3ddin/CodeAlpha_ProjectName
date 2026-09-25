"""
CodeAlpha Cyber Security Internship - Project Launcher
"""

import os
import sys
import subprocess
from colorama import init, Fore, Style

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

init(autoreset=True)

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_menu():
    print(f"""
{Fore.CYAN}+=============================================================================+
|   {Fore.YELLOW}🛡️  CODEALPHA CYBER SECURITY INTERNSHIP -- MASTER PROJECT LAUNCHER{Fore.CYAN}       |
|   {Fore.LIGHTBLACK_EX}All 4 Tasks Implemented & Ready for Evaluation & LinkedIn Showcase        {Fore.CYAN}|
+=============================================================================+{Style.RESET_ALL}

  {Fore.GREEN}[1]{Style.RESET_ALL} TASK 1: Basic Network Sniffer (Terminal CLI Mode)
  {Fore.GREEN}[2]{Style.RESET_ALL} TASK 1: Basic Network Sniffer (Live Web Dashboard) -> http://127.0.0.1:8000

  {Fore.CYAN}[3]{Style.RESET_ALL} TASK 2: Phishing Awareness Platform (Interactive Web Hub) -> http://127.0.0.1:8001

  {Fore.MAGENTA}[4]{Style.RESET_ALL} TASK 3: Vulnerability & Security Scanner (Terminal CLI Mode)
  {Fore.MAGENTA}[5]{Style.RESET_ALL} TASK 3: Vulnerability Scanner (Web Dashboard) -> http://127.0.0.1:8002

  {Fore.RED}[6]{Style.RESET_ALL} TASK 4: Network Intrusion Detection System (Terminal CLI Monitor)
  {Fore.RED}[7]{Style.RESET_ALL} TASK 4: NIDS SOC Dashboard (Web Interface) -> http://127.0.0.1:8003

  {Fore.YELLOW}[0]{Style.RESET_ALL} Exit
""")

def main():
    while True:
        print_menu()
        choice = input(f"{Fore.CYAN}Select an option [0-7]: {Style.RESET_ALL}").strip()

        if choice == "0":
            print(f"{Fore.GREEN}Exiting. Good luck with your CodeAlpha Internship submission!{Style.RESET_ALL}")
            break

        elif choice == "1":
            script = os.path.join(ROOT_DIR, "Task-01_Network-Sniffer", "sniffer_cli.py")
            subprocess.run([sys.executable, script])

        elif choice == "2":
            script = os.path.join(ROOT_DIR, "Task-01_Network-Sniffer", "sniffer_web.py")
            subprocess.run([sys.executable, script])

        elif choice == "3":
            script = os.path.join(ROOT_DIR, "Task-02_Phishing-Awareness-Platform", "app.py")
            subprocess.run([sys.executable, script])

        elif choice == "4":
            script = os.path.join(ROOT_DIR, "Task-03_Vulnerability-Scanner", "scanner_cli.py")
            subprocess.run([sys.executable, script])

        elif choice == "5":
            script = os.path.join(ROOT_DIR, "Task-03_Vulnerability-Scanner", "scanner_web.py")
            subprocess.run([sys.executable, script])

        elif choice == "6":
            script = os.path.join(ROOT_DIR, "Task-04_Intrusion-Detection-System", "nids_cli.py")
            subprocess.run([sys.executable, script])

        elif choice == "7":
            script = os.path.join(ROOT_DIR, "Task-04_Intrusion-Detection-System", "nids_web.py")
            subprocess.run([sys.executable, script])

        else:
            print(f"{Fore.RED}[!] Invalid selection. Please choose 0 to 7.{Style.RESET_ALL}")
        
        input(f"\n{Fore.LIGHTBLACK_EX}Press Enter to return to main menu...{Style.RESET_ALL}")

if __name__ == "__main__":
    main()
