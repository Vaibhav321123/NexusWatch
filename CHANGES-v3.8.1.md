# NexusWatch v3.8.1

- Removed the "Create account" tab from the sign-in page, the /api/auth/signup route and the ALLOW_SIGNUP setting.
- Only an admin can create accounts (Team page). The first admin is still made with `npm run create-admin`.
- If ALLOW_SIGNUP is set in your environment, you can delete it. It now does nothing.
- Existing accounts, including any that signed up themselves, are not touched. Check the Team page and remove any you do not recognise.
