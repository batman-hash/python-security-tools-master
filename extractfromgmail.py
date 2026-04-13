import os
import pickle
import pandas as pd
from datetime import timezone
from email.utils import parsedate_to_datetime

from google.auth.transport.requests import Request
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
TOKEN_FILE = 'token.json'
CREDENTIALS_FILE = 'credentials.json'
OUTPUT_CSV = 'emails.csv'

def authenticate():
    creds = None
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, 'rb') as token:
            creds = pickle.load(token)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
            creds = flow.run_local_server(port=0)
        with open(TOKEN_FILE, 'wb') as token:
            pickle.dump(creds, token)
    return creds

def fetch_all_inbox(service):
    messages = []
    page_token = None
    page = 1
    while True:
        kwargs = {'userId': 'me', 'labelIds': ['INBOX'], 'maxResults': 500}
        if page_token:
            kwargs['pageToken'] = page_token
        result = service.users().messages().list(**kwargs).execute()
        batch = result.get('messages', [])
        messages.extend(batch)
        print(f"  Page {page}: +{len(batch)} (total: {len(messages)})")
        page_token = result.get('nextPageToken')
        page += 1
        if not page_token:
            break
    return messages

def parse_message(service, msg_id):
    msg = service.users().messages().get(
        userId='me', id=msg_id, format='metadata',
        metadataHeaders=['Subject', 'From', 'To', 'Date']
    ).execute()
    headers = {h['name']: h['value'] for h in msg['payload']['headers']}
    date_raw = headers.get('Date', '')
    date_parsed = None
    if date_raw:
        try:
            date_parsed = parsedate_to_datetime(date_raw)
            if date_parsed.tzinfo is not None:
                date_parsed = date_parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except Exception:
            date_parsed = None
    return {
        'message_id': msg_id,
        'subject': headers.get('Subject', ''),
        'from': headers.get('From', ''),
        'to': headers.get('To', ''),
        'date': date_parsed,
        'snippet': msg.get('snippet', '')
    }

def save_results(records):
    if not records:
        print("\nNo data to save.")
        return
    df = pd.DataFrame(records)
    df = df.dropna(subset=['date'])
    df = df.sort_values('date').reset_index(drop=True)
    first_date = df['date'].min()
    last_date = df['date'].max()
    df['days_from_first'] = (df['date'] - first_date).dt.days
    print(f"\n--- Timeline ---")
    print(f"  First email : {first_date}")
    print(f"  Latest email: {last_date}")
    print(f"  Total span  : {last_date - first_date}")
    print(f"  Total emails: {len(df)}")
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Saved to {OUTPUT_CSV}")

def main():
    print("Authenticating...")
    creds = authenticate()
    service = build('gmail', 'v1', credentials=creds)

    print("\nFetching ALL inbox messages (no limit)...")
    msgs = fetch_all_inbox(service)
    print(f"\n{len(msgs)} messages found. Fetching details... (Ctrl+C to stop and save so far)")

    records = []
    try:
        for i, m in enumerate(msgs, 1):
            record = parse_message(service, m['id'])
            records.append(record)
            if i % 100 == 0:
                print(f"  Processed {i}/{len(msgs)}")
    except KeyboardInterrupt:
        print(f"\n\nInterrupted at {len(records)}/{len(msgs)} emails. Saving so far...")

    save_results(records)

if __name__ == '__main__':
    main()
EOFcd /home/kali/Downloads/Python-Security-Tools-master
source .venv/bin/activate
cat > extractfromgmail.py << 'EOF'
import os
import pickle
import pandas as pd
from datetime import timezone
from email.utils import parsedate_to_datetime

from google.auth.transport.requests import Request
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
TOKEN_FILE = 'token.json'
CREDENTIALS_FILE = 'credentials.json'
OUTPUT_CSV = 'emails.csv'

def authenticate():
    creds = None
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, 'rb') as token:
            creds = pickle.load(token)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
            creds = flow.run_local_server(port=0)
        with open(TOKEN_FILE, 'wb') as token:
            pickle.dump(creds, token)
    return creds

def fetch_all_inbox(service):
    messages = []
    page_token = None
    page = 1
    while True:
        kwargs = {'userId': 'me', 'labelIds': ['INBOX'], 'maxResults': 500}
        if page_token:
            kwargs['pageToken'] = page_token
        result = service.users().messages().list(**kwargs).execute()
        batch = result.get('messages', [])
        messages.extend(batch)
        print(f"  Page {page}: +{len(batch)} (total: {len(messages)})")
        page_token = result.get('nextPageToken')
        page += 1
        if not page_token:
            break
    return messages

def parse_message(service, msg_id):
    msg = service.users().messages().get(
        userId='me', id=msg_id, format='metadata',
        metadataHeaders=['Subject', 'From', 'To', 'Date']
    ).execute()
    headers = {h['name']: h['value'] for h in msg['payload']['headers']}
    date_raw = headers.get('Date', '')
    date_parsed = None
    if date_raw:
        try:
            date_parsed = parsedate_to_datetime(date_raw)
            if date_parsed.tzinfo is not None:
                date_parsed = date_parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except Exception:
            date_parsed = None
    return {
        'message_id': msg_id,
        'subject': headers.get('Subject', ''),
        'from': headers.get('From', ''),
        'to': headers.get('To', ''),
        'date': date_parsed,
        'snippet': msg.get('snippet', '')
    }

def save_results(records):
    if not records:
        print("\nNo data to save.")
        return
    df = pd.DataFrame(records)
    df = df.dropna(subset=['date'])
    df = df.sort_values('date').reset_index(drop=True)
    first_date = df['date'].min()
    last_date = df['date'].max()
    df['days_from_first'] = (df['date'] - first_date).dt.days
    print(f"\n--- Timeline ---")
    print(f"  First email : {first_date}")
    print(f"  Latest email: {last_date}")
    print(f"  Total span  : {last_date - first_date}")
    print(f"  Total emails: {len(df)}")
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Saved to {OUTPUT_CSV}")

def main():
    print("Authenticating...")
    creds = authenticate()
    service = build('gmail', 'v1', credentials=creds)

    print("\nFetching ALL inbox messages (no limit)...")
    msgs = fetch_all_inbox(service)
    print(f"\n{len(msgs)} messages found. Fetching details... (Ctrl+C to stop and save so far)")

    records = []
    try:
        for i, m in enumerate(msgs, 1):
            record = parse_message(service, m['id'])
            records.append(record)
            if i % 100 == 0:
                print(f"  Processed {i}/{len(msgs)}")
    except KeyboardInterrupt:
        print(f"\n\nInterrupted at {len(records)}/{len(msgs)} emails. Saving so far...")

    save_results(records)

if __name__ == '__main__':
    main()
EOFcd /home/kali/Downloads/Python-Security-Tools-master
source .venv/bin/activate
cat > extractfromgmail.py << 'EOF'
import os
import pickle
import pandas as pd
from datetime import timezone
from email.utils import parsedate_to_datetime

from google.auth.transport.requests import Request
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
TOKEN_FILE = 'token.json'
CREDENTIALS_FILE = 'credentials.json'
OUTPUT_CSV = 'emails.csv'

def authenticate():
    creds = None
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, 'rb') as token:
            creds = pickle.load(token)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
            creds = flow.run_local_server(port=0)
        with open(TOKEN_FILE, 'wb') as token:
            pickle.dump(creds, token)
    return creds

def fetch_all_inbox(service):
    messages = []
    page_token = None
    page = 1
    while True:
        kwargs = {'userId': 'me', 'labelIds': ['INBOX'], 'maxResults': 500}
        if page_token:
            kwargs['pageToken'] = page_token
        result = service.users().messages().list(**kwargs).execute()
        batch = result.get('messages', [])
        messages.extend(batch)
        print(f"  Page {page}: +{len(batch)} (total: {len(messages)})")
        page_token = result.get('nextPageToken')
        page += 1
        if not page_token:
            break
    return messages

def parse_message(service, msg_id):
    msg = service.users().messages().get(
        userId='me', id=msg_id, format='metadata',
        metadataHeaders=['Subject', 'From', 'To', 'Date']
    ).execute()
    headers = {h['name']: h['value'] for h in msg['payload']['headers']}
    date_raw = headers.get('Date', '')
    date_parsed = None
    if date_raw:
        try:
            date_parsed = parsedate_to_datetime(date_raw)
            if date_parsed.tzinfo is not None:
                date_parsed = date_parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except Exception:
            date_parsed = None
    return {
        'message_id': msg_id,
        'subject': headers.get('Subject', ''),
        'from': headers.get('From', ''),
        'to': headers.get('To', ''),
        'date': date_parsed,
        'snippet': msg.get('snippet', '')
    }

def save_results(records):
    if not records:
        print("\nNo data to save.")
        return
    df = pd.DataFrame(records)
    df = df.dropna(subset=['date'])
    df = df.sort_values('date').reset_index(drop=True)
    first_date = df['date'].min()
    last_date = df['date'].max()
    df['days_from_first'] = (df['date'] - first_date).dt.days
    print(f"\n--- Timeline ---")
    print(f"  First email : {first_date}")
    print(f"  Latest email: {last_date}")
    print(f"  Total span  : {last_date - first_date}")
    print(f"  Total emails: {len(df)}")
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Saved to {OUTPUT_CSV}")

def main():
    print("Authenticating...")
    creds = authenticate()
    service = build('gmail', 'v1', credentials=creds)

    print("\nFetching ALL inbox messages (no limit)...")
    msgs = fetch_all_inbox(service)
    print(f"\n{len(msgs)} messages found. Fetching details... (Ctrl+C to stop and save so far)")

    records = []
    try:
        for i, m in enumerate(msgs, 1):
            record = parse_message(service, m['id'])
            records.append(record)
            if i % 100 == 0:
                print(f"  Processed {i}/{len(msgs)}")
    except KeyboardInterrupt:
        print(f"\n\nInterrupted at {len(records)}/{len(msgs)} emails. Saving so far...")

    save_results(records)

if __name__ == '__main__':
    main()
