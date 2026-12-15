# Wipe all demo data and reseed (asks for confirmation). Examples:
#   .\reset_demo.ps1                      # database currently in use
#   .\reset_demo.ps1 --db both --yes      # PostgreSQL and SQLite, no prompt
#   .\reset_demo.ps1 --reset-admin-settings
.\.venv\Scripts\python.exe scripts\reset_demo.py @args
