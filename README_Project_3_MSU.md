Threat Hunting and Analysis Project
By Noah Asa James

01 Monitoring Environment
Scenario
This is an investigation on Virtual Space Industries (VSI).

The company is concerned that their competitor, JobeCorp, is launching cyberattacks on them.

VSI is concerned with their Windows environment and their Apache web server.

This investigation analyzes those logs with Splunk to determine if there is any unusual activity.

Splunk Security Add-On
Used as a tool in the environment to assist with data analysis.

Data Source Integration: Can collect and parse various types of Windows Data.

Automated Parsing: Extracts and creates relevant fields, particularly with Windows logs.

Common Information Model (CIM) Compliance: Standardizes Windows log data and allows users to consistently create searches and dashboards.

Pre-built Knowledge Objects: Includes premade reports, dashboards, and alerts ready to use.

02 Attack Analysis & Project Summary
Windows Environment Analysis
Date of Attack: March 25, 2020.

Timeframe: Attacks occurred from 11:00 AM to the end of 12:00 PM.

Findings: * A large number of successful attempts to get into the system were observed.

Several highly suspicious activities occurred during the attack window that gravely put the users and the data at risk.

Specific recorded activities included: "account was locked out", "account was deleted", and "account logged on successfully".

Apache Web Server Analysis
Date of Attack: March 25, 2020.

Attacker Geolocation: The attacks seemed to originate from Ashburn, Maryland.

Methodology: Based on the massive amount of HTTP requests made, this was determined to be a brute force attack.

Attacker Intent: Based on the specific URIs the attackers were trying to access, they wanted to log into the server. It is believed they were explicitly interested in data exfiltration.

03 Future Mitigations
To protect Virtual Space Industries (VSI) from future threat actions, the following mitigations are recommended based purely on the investigation results:

Windows Environment Mitigations
Apply Advanced Security Compliance Toolkit: Use this to reduce the overall attack surface by cleanly removing any remaining bloatware.

Secure Remote Access: Establish stricter controls and maintain consistent, active monitorization of remote brute-force attempts.

Apache Web Server Mitigations
Limit Logins by Referrer Domain: Restrict access attempts originating from single external fields.

Implement CAPTCHA Thresholds: Deploy an automated CAPTCHA challenge immediately after 50 login requests have been made from an entity within the same hour.
