@echo off
cd /d "%~dp0"
set PYTHONPATH=src
python -m traffic_monitor.gui
if errorlevel 1 pause