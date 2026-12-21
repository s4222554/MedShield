# MedShield

MedShield is a local security demo for a simulated hospital EHR. It has Secure and Vulnerable modes.

> Vulnerable Mode is intentionally unsafe. Use the app only on your own computer, and never enter real patient data.

## First-time setup

Install Python 3.14, then open Command Prompt in the project folder and run:

```cmd
py -3.14 -m venv .venv
.\.venv\Scripts\activate
python -m pip install -r requirements.txt
```

You only need to do this once.

## Start the app

**In VS Code:** Open `main.py` and select **Run Python File**.

**Outside VS Code:** Open Command Prompt, go to the project folder, and run:

```cmd
cd /d "C:\path\to\MedShield_Code"
main.py
```

Open **http://localhost:5000/** in your browser. Use the link at the top of the page to switch modes. Press **Ctrl+C** in the terminal to stop the app.

To run the verification demo instead, use:

```cmd
main.py --demo
```
