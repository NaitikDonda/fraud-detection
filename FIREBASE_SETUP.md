# Firebase Setup Guide for PayGuard

## Step 1: Enable Authentication (Email/Password)

1. Go to https://console.firebase.google.com/project/fraud-detection-57b8c/overview
2. Click **"Authentication"** in the left sidebar
3. Click **"Get started"** or **"Sign-in method"**
4. Find **"Email/Password"** and click it
5. Toggle **"Enable"** to ON
6. Click **"Save"**

## Step 2: Enable Firestore Database

1. In Firebase Console, click **"Firestore Database"** in left sidebar
2. Click **"Create database"**
3. Select **"Start in test mode"**
4. Click **"Next"**
5. Choose your region (asia-south1 for India)
6. Click **"Enable"**

## Step 3: Set Firestore Rules

1. Go to Firestore Database → Rules tab
2. Paste these rules for development:

```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
```

3. Click **"Publish"**

## Step 4: Enable Required APIs

1. Go to https://console.cloud.google.com/apis/dashboard?project=fraud-detection-57b8c
2. Click **"Enable APIs and Services"**
3. Search and enable:
   - **Cloud Firestore API**
   - **Identity Toolkit API**
   - **Token Service API**

## Step 5: Wait & Test

1. Wait 2-3 minutes for changes to propagate
2. Refresh your app
3. Try registering a new account

## Troubleshooting

**Error: "auth/configuration-not-found"**
→ Email/Password auth is not enabled. Complete Step 1.

**Error: "Firestore API has not been used"**
→ Firestore is not enabled. Complete Step 2.

**Error: "permission-denied"**
→ Firestore rules are too strict. Complete Step 3.

## Security Note

The rules above allow ALL access for development. For production, use:

```javascript
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
```
