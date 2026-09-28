# Kobatela 
## Overview
Kobatela is a personal electronic health record for people in the Democratic Republic of Congo and other African settings where you cannot count on the health system to keep your records for you. Patients often move between clinics, pharmacies and towns, records stay on paper or with a single facility, and when something goes wrong there is no file to look at. Kobatela puts the record in the hands of the person it belongs to.

Users keep their medical history, medications, lab reports, vaccinations and emergency information in one place, set reminders, and print a summary to take to any clinic. Because many people around them use basic phones, the Care Circle lets a partner, relative, friend or community health worker follow selected parts of the record and check in on missed doses or boosters over USSD and SMS, with no smartphone or internet needed.

### Who it is for
- Individuals and families who manage their own care because services are far away, interrupted or unaffordable
- People on long treatments or vaccine schedules who benefit from someone close holding them accountable
- Anyone who needs to show their history at a new facility, including people who move often or have been displaced

## Features 
- Landing and About pages: A home page that explains Kobatela, and an About page on why I built it
- Demo account: Anyone can look around with made-up data, no signup needed
- Getting started guide: Five steps on the dashboard that tick themselves off as you fill in your record
- User Authentication: Secure signup/login with password hashing
Medical History Tracking: Record and manage past medical conditions, procedures, and events
- Medication Management: Track current medications with dosages, frequencies, and notes
- Vaccination Records: Maintain immunization history with booster due dates
- Lab Reports: Store and organize test results and medical documents
- Emergency Information: Critical health details for emergency situations
- PDF Export: Generate printable reports for doctors or emergency use
- Reminders: Set alerts for medications, appointments, and boosters
- Care Circle: Let a partner, relative or friend see the sections you choose and check in on your reminders from any phone over USSD, with SMS nudges when something is due

## Technology Stack 
- Backend
 Python/Flask
 MongoDB (with PyMongo) for database
 Passlib for secure password hashing
 Flask-WTF for CSRF protection
 ReportLab for PDF generation
 Africa's Talking for USSD and SMS

- Frontend
 HTML, CSS, JavaScript
 Flask templating (Jinja2)
 Bootstrap for responsive design
 AJAX for asynchronous requests


- Development Tools
 VS Code
 Python virtual environment
 MongoDB Atlas and  Local MongoDB
 dotenv for environment variables

## Setup Instructions
### Prerequisites
* Python 3.x installed
* MongoDB (either Atlas cloud service or Compass for local installation)
* VS Code  or other code editor

### Local Installation 
1. Clone the repository and  go to the root directory for this project with: 
 git clone https://github.com/lilalajemima/personal_health_record.git  then cd personal_health_record

2. Create and activate a virtual environment with: 
 python -m venv venv then source venv/bin/activate

3. Install dependencies: 
 pip install -r requirements.txt

4. Create a .env file in the root directory( whereby the app.py is ) with your configuration 
 SECRET_KEY=your flask secret key
 MONGO_URI= your connection string 
 FLASK_DEBUG=1 (only on your own machine, leave it out in production)

5. Run the application to get your web link with:
 python app.py

6. (Optional) Set up the demo account with:
 flask --app app seed-demo
 This creates demo@kobatela.app with made-up records, or resets it if it already exists. The "Try the demo account" buttons log straight into it.

## Deploying on Vercel
Kobatela runs on Vercel as a single Flask function. Uploaded files are kept in MongoDB, so nothing needs a disk.

1. Push the repo to GitHub, then in Vercel choose Add New, Project and import it. Vercel finds app.py on its own, there is no build command to set
2. Under Settings, Environment Variables add:
 - SECRET_KEY: a long random value
 - MONGO_URI: your Atlas connection string
 - CRON_SECRET: another long random value. The scheduled jobs refuse to run without it
 - USSD_CALLBACK_TOKEN, AT_USERNAME, AT_API_KEY and USSD_CODE for the care circle (see the simulator steps below)
 - Do not set FLASK_DEBUG
3. In MongoDB Atlas go to Network Access and allow 0.0.0.0/0. Vercel doesn't have a fixed IP address, so Atlas can't be limited to one. Because of that, use a strong password and a database user that only has access to the kobatela database
4. Deploy. Then create the demo account by opening this once (replace the values), or run flask --app app seed-demo on your own computer with the same MONGO_URI:
 curl -H "Authorization: Bearer YOUR_CRON_SECRET" https://your-app.vercel.app/api/cron/reset-demo
5. In the Africa's Talking dashboard set the USSD callback URL to https://your-app.vercel.app/ussd?token=YOUR_USSD_CALLBACK_TOKEN

What to know:
- vercel.json schedules two daily jobs: /api/cron/nudges (the SMS nudges) and /api/cron/reset-demo (puts the demo account back to how it started). Times are in UTC, and on Vercel's free Hobby plan they can run up to an hour late
- Flask commands like send-nudges and seed-demo still work locally, Vercel just can't run them, which is why the cron routes exist
- Uploads are limited to 4 MB because Vercel rejects larger requests
- Static files live in public/static so Vercel can serve them from its CDN
- Files uploaded before the move to MongoDB, for example on Render's disk, are not copied over

## Common errors you might encounter from experience: 
1. MongoDB Connection Issues: Verify connection string in .env file, If  you can't connect to your cloud database, running local MongoDB is easier with less requirements like SSL Certification. This will help you build your flask backend routes as you debug your cloud database.

2. File Upload Problems: Check the file size (4 MB max) and allowed extensions (png, jpg, jpeg, pdf). Uploaded files are stored in your MongoDB database, so a failed upload usually means the database connection or the database user needs write access

3. Environment Variables Not Loading: Ensure that the  .env file is in the root directory and restart Flask after making changes to .env

## Demo account
- Run flask --app app seed-demo once to create it. On Render, run it as a daily cron job (next to send-nudges) so the demo resets every day. On Vercel the daily reset is already set up in vercel.json
- Set DEMO_EMAIL in .env if you want a different address for it
- The demo is shared by everyone who tries it, so it can't upload files, change the profile or password, or send SMS. Adding someone to the care circle shows the invitation code on screen instead of texting it
- Every record in it is fictional

## Care Circle (USSD and SMS)
In many places, including large parts of the DRC, health programmes that depend on clinics and institutions are hard to rely on, so people end up managing their own care. The care circle builds on the treatment supporter idea used in TB and HIV programmes: someone close to you helps you stay on track.

- From the Care Circle page you add someone by phone number and choose what they can see (emergency info, vaccines, medications, reminders)
- They get an SMS with a 6-digit code, dial the USSD code, accept the invitation and set a 4-digit PIN
- After that they can dial in from any phone, no smartphone or data needed, enter their PIN and see only the sections you shared
- When a reminder or booster is due they get an SMS nudge (with no health details in it) and can dial in to confirm they checked in with you
- You see every view and check-in under Recent Activity, can change what each person sees, and can remove anyone at any time

### Trying it with the Africa's Talking simulator
1. Create a free account at africastalking.com and open the sandbox app
2. Under USSD, create a service code and set the callback URL to https://your-app-url/ussd?token=your USSD_CALLBACK_TOKEN
3. Under Settings, generate a sandbox API key
4. Add these to your .env
 AT_USERNAME=sandbox
 AT_API_KEY=your sandbox api key
 USSD_CODE=the service code you created, for example *384*1234#
 USSD_CALLBACK_TOKEN=any long random string
5. Add someone to your care circle using a phone number you will use in the simulator, then open the simulator, enter that number and dial the code
6. To send nudges for anything due, run: flask --app app send-nudges (on Render, set this up as a daily cron job; on Vercel it's already scheduled in vercel.json)

If AT_API_KEY is not set, SMS messages are written to the log instead and the invitation code is shown on screen after you add someone.

Going live in the DRC needs a USSD shortcode agreement with the mobile operators and approval from the regulator, so the simulator is the current scope.

## Security notes
- Uploaded files are stored outside the static folder and are only served to the signed-in owner
- Sessions only hold the user id and display name, never health data
- All forms are protected against CSRF
- Accounts are locked for 15 minutes after 5 failed login attempts
- The app refuses to start without a SECRET_KEY
- Care circle members need a PIN for every USSD session and are locked out for 30 minutes after 3 wrong PINs
- The USSD callback only accepts requests carrying the secret token, and SMS nudges never contain health details

## User guide and Deployed Solution 
1. Registration: Create an account with your email and basic information, or click "Try the demo account" on the home page to look around first

2. Dashboard: Overview of medications, upcoming reminders, and recent activity. New accounts get a getting started guide here that walks through the first five steps

3. Medical History: Add past conditions, surgeries, or hospitalizations

4. Medications: Track current prescriptions with dosage instructions

5. Lab Reports: Upload and organize test results

6. Vaccinations: Maintain immunization records

7. Emergency Info: Store critical health information for emergencies

8. PDF Export: Generate printable versions of your health records

- https://kobatelaa.onrender.com/

## Roadmap
- French, Lingala and Swahili versions of the web app and USSD menus
- A USSD shortcode agreement with Congolese mobile operators for a live pilot
- Export to HL7 FHIR so records can move into clinic systems such as DHIS2 Tracker or OpenMRS
- Offline use for areas with unreliable connectivity

## Contributor
Lilala Runiga Jemima 