-- A fresh authenticator code entered before a sensitive action (step-up),
-- or to finish an SSO sign-in for an account with 2FA.
ALTER TYPE "AuditAction" ADD VALUE 'USER_STEP_UP';
