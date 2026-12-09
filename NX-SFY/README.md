# NX-SFY Web Control

A responsive website + Python (Flask) backend starter.

## Files
- `app.py` — Flask API and demo service state
- `templates/index.html` — website page
- `static/style.css` — responsive styling
- `static/app.js` — start/stop buttons and live status polling

## Run locally
```bash
python -m pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:8000`.

## Deploy
1. Upload the contents of this folder to your second GitHub repository.
2. Configure your Python host to install from `requirements.txt`.
3. Set the start command to `gunicorn app:app --bind 0.0.0.0:$PORT`.
4. Ensure the host provides the `PORT` environment variable.

The Start/Stop controls operate a harmless demo service state only. They do not create game accounts, automate game sessions, or bypass any game's authentication or anti-abuse protections. Add only tasks you own and are authorized to run.
