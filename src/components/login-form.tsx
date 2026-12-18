"use client"

import Link from "next/link"
import { useActionState } from "react"
import { useFormStatus } from "react-dom"
import { cn } from "cn"

import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldSeparator,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  loginAction,
  registerAction,
  ssoSignInAction,
  type AuthActionState,
} from "@/app/_actions/auth"

function SubmitButton({ label }: { label: string }) {
  const { pending } = useFormStatus()
  return (
    <Button type="submit" disabled={pending}>
      {pending ? "Please wait..." : label}
    </Button>
  )
}

export function LoginForm({
  mode = "login",
  notice,
  invite,
  sso,
  ssoError,
  className,
  ...props
}: {
  mode?: "login" | "register"
  notice?: string
  /** Registering from an invite link: its secret and the invited address. */
  invite?: { token: string; email: string }
  /** Present when an OIDC provider is configured. */
  sso?: { name: string }
  /** Why the last SSO attempt was refused, from /login?error=… */
  ssoError?: string
} & React.ComponentProps<"div">) {
  const isRegister = mode === "register"
  const [state, formAction] = useActionState<AuthActionState, FormData>(
    isRegister ? registerAction : loginAction,
    {},
  )

  return (
    <div className={cn("flex flex-col gap-6", className)} {...props}>
      <Card className="overflow-hidden p-0">
        <CardContent className="grid p-0 md:grid-cols-2">
          <form action={formAction} className="p-6 md:p-8">
            <FieldGroup>
              <div className="flex flex-col items-center gap-2 text-center">
                <h1 className="text-2xl font-bold">
                  {isRegister ? "Create an account" : "Welcome back"}
                </h1>
                <p className="text-balance text-muted-foreground">
                  {isRegister
                    ? "Sign up for your Zenstier account"
                    : "Login to your Zenstier account"}
                </p>
              </div>
              {notice && (
                <p className="rounded-md bg-muted px-3 py-2 text-center text-sm text-muted-foreground">
                  {notice}
                </p>
              )}

              {isRegister && invite && (
                <input type="hidden" name="invite" value={invite.token} />
              )}
              {isRegister && (
                <Field>
                  <FieldLabel htmlFor="name">Name</FieldLabel>
                  <Input
                    id="name"
                    name="name"
                    type="text"
                    placeholder="John Doe"
                    autoComplete="name"
                    required
                  />
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="email">Email</FieldLabel>
                <Input
                  id="email"
                  name="email"
                  type="email"
                  placeholder="m@example.com"
                  autoComplete="email"
                  required
                  {...(isRegister && invite
                    ? { defaultValue: invite.email, readOnly: true }
                    : {})}
                />
              </Field>
              <Field>
                <div className="flex items-center">
                  <FieldLabel htmlFor="password">Password</FieldLabel>
                  {!isRegister && (
                    <a
                      href="#"
                      className="ml-auto text-sm underline-offset-2 hover:underline"
                    >
                      Forgot your password?
                    </a>
                  )}
                </div>
                <Input
                  id="password"
                  name="password"
                  type="password"
                  autoComplete={isRegister ? "new-password" : "current-password"}
                  minLength={8}
                  required
                />
              </Field>
              {!isRegister && (
                <Field>
                  <FieldLabel htmlFor="totp">
                    Two-factor code{" "}
                    <span className="font-normal text-muted-foreground">
                      (if enabled)
                    </span>
                  </FieldLabel>
                  <Input
                    id="totp"
                    name="totp"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="123456"
                    maxLength={20}
                  />
                </Field>
              )}

              {(state.error ?? ssoError) && (
                <p
                  role="alert"
                  className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
                >
                  {state.error ?? ssoError}
                </p>
              )}
              <Field>
                <SubmitButton label={isRegister ? "Sign up" : "Login"} />
              </Field>
              {sso && (
                <>
                  <FieldSeparator className="*:data-[slot=field-separator-content]:bg-card">
                    Or continue with
                  </FieldSeparator>
                  <Field>
                    {/* Inside the password form, so it overrides the action
                        and skips the email/password `required` checks. */}
                    <Button
                      variant="outline"
                      type="submit"
                      formAction={ssoSignInAction}
                      formNoValidate
                    >
                      {sso.name}
                    </Button>
                  </Field>
                </>
              )}
              <FieldDescription className="text-center">
                {isRegister ? (
                  <>
                    Already have an account? <Link href="/login">Login</Link>
                  </>
                ) : (
                  <>
                    Don&apos;t have an account?{" "}
                    <Link href="/register">Sign up</Link>
                  </>
                )}
              </FieldDescription>
            </FieldGroup>
          </form>
          <div className="relative hidden bg-muted md:block">
            <img
              src="/login-cover.svg"
              alt="Image"
              className="absolute inset-0 h-full w-full object-cover dark:brightness-[0.2] dark:grayscale"
            />
          </div>
        </CardContent>
      </Card>
      <FieldDescription className="px-6 text-center">
        By clicking continue, you agree to our <a href="#">Terms of Service</a>{" "}
        and <a href="#">Privacy Policy</a>.
      </FieldDescription>
    </div>
  )
}
