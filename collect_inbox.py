import os
import base64
import pandas as pd
from email.utils import parsedate_to_datetime
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
CWD = os.getcwd()

def authenticate():
    creds_path = os.path.join(CWD, 'credentials.json')
    flow = InstalledAppFlow.from_client_secrets_file(creds_path, SCOPES)
    return flow.run_local_server(port=0)

def get_all_emails(service):
    email_data = []
    page_token = None
    total = 0

    while True:
        kwargs = {'userId': 'me', 'labelIds': ['INBOX'], 'maxResults': 500}
        if page_token:
            kwargs['pageToken'] = page_token

        results = service.users().messages().list(**kwargs).execute()
        messages = results.get('messages', [])

        for msg in messages:
            msg_detail = service.users().messages().get(
                userId='me', id=msg['id'], format='full').execute()

            headers = msg_detail['payload']['headers']
            subject = sender = date = recipient = ''

            for h in headers:
                if h['name'] == 'Subject':
                    subject = h['value']
                elif h['name'] == 'From':
                    sender = h['value']
                elif h['name'] == 'To':
                    recipient = h['value']
                elif h['name'] == 'Date':
                    try:
                        date = parsedate_to_datetime(h['value'])
                    except:
                        date = h['value']

            snippet = msg_detail.get('snippet', '')
            labels = ', '.join(msg_detail.get('labelIds', []))

            email_data.append({
                'Subject': subject,
                'From': sender,
                'To': recipient,
                'Date': date,
                'Snippet': snippet,
                'Labels': labels,
                'Message_ID': msg['id']
            })

            total += 1
            if total % 50 == 0:
                print(f"  Collected {total} emails...")

        page_token = results.get('nextPageToken')
        if not page_token:
            break

    return email_data

def main():
    print(f"Working directory: {CWD}")
    creds = authenticate()
    service = build('gmail', 'v1', credentials=creds)

    profile = service.users().getProfile(userId='me').execute()
    gmail_account = profile['emailAddress']
    print(f"Collecting emails from: {gmail_account}")

    emails = get_all_emails(service)
    print(f"\nTotal emails collected: {len(emails)}")

    # Save with account name in filename
    safe_name = gmail_account.replace('@', '_').replace('.', '_')
    filename = os.path.join(CWD, f'inbox_{safe_name}.csv')
    df = pd.DataFrame(emails)
    df.to_csv(filename, index=False)
    print(f"Saved to: {filename}")

if __name__ == '__main__':
    main()
