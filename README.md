# SIEM Log Parser (Multi-Source  JSON Normalizer)

A lightweight, production-ready Python tool that parses multiple log types  
(Windows Event Logs, Sysmon, Linux auth.log, Apache access/error logs)  
into clean, SIEM-ready JSON format.

##  Supported Log Types
- Windows Event Logs (Exported .txt/XML)
- Sysmon Logs
- Linux auth.log
- Apache access.log / error.log

##  Features
- Automatic log type detection
- Regex-based parsing
- JSON structured output
- Compatible with SIEMs: Wazuh, Elastic, Splunk
- Extendable rule structure

##  Usage
python parser.py --input examples/auth.log --output output/parsed.json
