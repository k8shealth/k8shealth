# Changelog

What changed in each published k8shealth release, newest first. The lines of a release are also the message of its
commit in this repository.

## 1.0.431 - 2026-12-30

- Fixed: "Redeploy" was refused for DaemonSets, and for every app when the agent update rule was also on. Update the `k8shealth-policy` chart together with the manager.
- "Restart" and "Redeploy" in the pod window are now two red buttons.

## 1.0.430 - 2026-12-30

- New: "Redeploy" in the pod window replaces every pod of an app by its own rollout strategy, and warns first when that means downtime. Off until you turn it on with `redeploy.enabled` and `redeploy.namespaces`; it needs the matching `redeploy.enabled` rule of the policy chart, the "Redeploy apps" permission and two-step verification.

## 1.0.429 - 2026-12-29

- Fixed: a "Worker failure" incident could stay open after everything on the worker had recovered. It now closes by itself.

## 1.0.428 - 2026-12-29

- Fixed: Access guard incidents closed by themselves after 5 minutes and opened again at the next scan, alerting each time. They now stay open until the guard finds the problem gone.

## 1.0.427 - 2026-12-29

- Access guard: a Cloudflare skip rule that lets visitors past a restriction on an internal system now opens an incident and alerts, not only a warning on the screen.

## 1.0.426 - 2026-12-28

- Fixed: a member without two-step verification could be asked for a setup code at k8shealth.io sign-in with no way to get one. Administrators can now issue a code to any such member under Users.

## 1.0.425 - 2026-12-28

- New: Prometheus Alertmanager can send its alerts to the manager. A firing alert opens an incident and a resolved one closes it. Set it up under Settings > Integrations > Alertmanager.
- New: restart a single pod from the dashboard, also on the phone. Off until you turn it on with `podRestart.enabled=true`; it needs the new "Restart pods" permission (administrators have it) and two-step verification.
- Link a phone by comparing a number. The screen shows what it is waiting for and asks again by itself.
- Signing in with k8shealth.io on the wrong account now says who you are and offers another account.
- The setup wizard moves on by itself once a step is done.
- Access guard no longer reports a lost IP restriction when Cloudflare does not answer.
- Fixed popups that stayed on screen after an incident closed; popups now follow the mouse without redrawing the dashboard.

## 1.0.420 - 2026-12-24

- Security: two fixes to sign-in with two-step verification. Upgrade recommended.
- After a typed code, only a phone that was already allowed to sign in once is asked to turn phone sign-in on again. For any other phone an administrator clicks "Allow sign-in" and compares the code.
- Phone app: "Sign out" now signs you out, so you can switch accounts.

## 1.0.419 - 2026-12-24

- When saving something fails, the dashboard now says why instead of doing nothing; a failed incident note keeps the editor open.
- "Saving…", "Loading…" and similar show an ellipsis again instead of a question mark.

## 1.0.418 - 2026-12-24

- Installing with the bundled database on a cluster with no default StorageClass now stops at once and says how to fix it, instead of waiting until it times out.
- Running the install command again within 24 hours of the first install now prints the setup code.

## 1.0.417 - 2026-12-24

- "Call in" is always in the header. For a problem no alert has caught, it asks what is wrong and opens a manual incident: only the people you choose are alerted, you resolve it by hand, and it stays out of the statistics.
- Calling someone in reaches their phone at once, calls again after 2 minutes, and shows live who is being reached.
- The text message of a call-in now carries the answer link. Without the phone app it is sent at once.

## 1.0.416 - 2026-12-24

- The desktop app no longer shows the "Sign in to your cluster?" question; only your phone can answer it.
- After reinstalling the app or changing phone, the new phone is offered for sign-in again after you type your code once, even though the old one was never removed.

## 1.0.415 - 2026-12-24

- Simpler sign-in page: it shows the quickest way only ("Sign in with k8shealth.io", or your fingerprint in the app), with the rest under "Other ways to sign in". The "Remember me" switch is gone; you stay signed in as before.
- iPhone: the question that turns phone sign-in on now shows up (needs app 3.27).
- With two phones, both now get your notifications and sign-in questions; before, only the one opened last did.
- Password sign-in can now be turned off with only "Sign in with k8shealth.io" switched on. Administrators with two-step verification can still use their password under "Other ways to sign in" when k8shealth.io cannot be reached. If you had turned password sign-in off without Google sign-in, this takes effect after the upgrade.
- The cluster's own Google sign-in is deprecated and will be removed in a later release. It keeps working where it is already set up; use "Sign in with k8shealth.io" for new setups.

## 1.0.414 - 2026-12-23

- Security: the question that turns phone sign-in on now reaches only the phone you signed in on. Upgrade from 1.0.413.

## 1.0.413 - 2026-12-23

- After typing your two-step code on a cluster, your approved phone asks once: confirm with your fingerprint and the phone replaces the code there. No popup on the computer and no code to compare.

## 1.0.412 - 2026-12-23

- After typing your two-step code on a cluster, it offers "Use your phone next time?": one Yes and your fingerprint replaces the code there.

## 1.0.411 - 2026-12-23

- A phone approved before phone sign-in existed no longer has to be approved again: open "Your clusters" on it, then an administrator clicks "Allow sign-in".
- Phone app: when a cluster cannot connect, the error stays with that cluster and you can switch to another one.

## 1.0.410 - 2026-12-23

- The dashboard top bar no longer overlaps when side panels are open or the window is narrow.
- The "Phone alerts" entry is gone from the web menu; alert settings are in the phone apps.

## 1.0.409 - 2026-12-23

- Phone app: tapping your connected cluster on "Your clusters" takes you back to it.
- The address shown on a phone sign-in question can no longer be faked by the sender.

## 1.0.408 - 2026-12-23

- Android: the sign-in question can open by itself while you use another app (allow "Display over other apps" when the app asks).
- Signing in to k8shealth.io now asks your phone by default: enter your code once in the phone app and that phone is registered.
- A phone whose access to a cluster was removed goes straight to the access steps instead of waiting for a timeout, and no longer flashes the Android error page (updated app).
- The matching code stands out in the device approval window.

## 1.0.407 - 2026-12-23

- k8shealth.io can ask your phone "Is it you signing in?" instead of for a code: turn on "Use this phone to confirm sign-ins" on the Your clusters page of the updated app.
- Security: a person invited from the k8shealth.io portal now needs the setup code (an administrator issues it under Users) or an approved phone on first sign-in, with any sign-in method.
- Security: Sign in with Google no longer creates accounts for unknown addresses unless allowed e-mail domains are set.
- The "Is it you signing in?" question shows the account and says when it is the desktop app (the logo and the account line need the updated phone app).
- On iPhone the question has the same look and opens by itself while the app is open (updated app).

## 1.0.406 - 2026-12-23

- Signing in on a computer can be approved on your phone: it asks "Is it you?" over the lock screen (Android; a notification on iPhone), and Yes with your fingerprint or screen lock replaces the authenticator code (phone approved for sign-in and updated app; the code still works).
- A new member whose phone is already approved can confirm the first computer sign-in on it instead of typing the setup code.
- Administrators can issue a new setup code when one was lost or expired.
- Resetting or turning off two-step verification now also stops that person's phones from signing in until an administrator allows them again.
- The invitation e-mail and the app explain better how to sign in the first time.
- A phone that cannot open the cluster yet no longer gets a push asking to approve a device.
- In the phone apps, a cluster you have no access to opens its steps directly, without showing the connecting screen first (updated app).

## 1.0.405 - 2026-12-22

- In the phone apps, picking a cluster the phone has no access to shows the steps (request, approval, connect) and moves through them by itself (needs the updated app).
- The phone's approval code is larger and easier to read (updated app).

## 1.0.404 - 2026-12-22

- An approved phone is asked for fingerprint, face or screen lock as soon as the sign-in page opens; the button only appears to try again.
- In the phone apps, k8shealth.io pages open even when a cluster cannot be reached, for example after this phone's access was removed (needs the updated app).

## 1.0.403 - 2026-12-22

- Administrators get a normal notification when a phone or computer waits for approval, and tapping it in the phone app opens the request.
- An approved phone can sign in to its cluster with fingerprint, face or screen lock (needs the updated phone app). The approver compares a matching code, and changes to users, access and security from such a session also ask for the authenticator code.

## 1.0.395 - 2026-12-21

- The public agent image is signed, and the policy chart ships the public key to verify it.
- Generating a tunnel QR code works again.
- Dates and times follow your computer's regional format, including API token, remote manager and heartbeat history times.
- The agent measures the network connection to the manager, and the manager flags pods with a slow one.
- Alerts name every failing check of a pod; repeat and escalation titles show how many more are failing.
- Failing checks are listed first on the Pod Checks tab.
- Repeated failures of some checks are now counted, so their incident opens.
- The tunnel skips worker nodes that are not ready.
- Health score check buttons no longer fail with "Deployment name not available".

## 1.0.394 - 2026-12-21

- Flow is a full-screen page with search, filters, usage details and new layouts.
- You can change the manager's encryption key without losing stored authenticator secrets and registry passwords.
- Two-step verification is required on new installs.
- A new phone can be approved with an authenticator code (off by default).

## 1.0.390 - 2026-12-17

- One desktop popup per alert when two escalation steps page the same person.
- Databases page: servers start collapsed and remember your choices.

## 1.0.388 - 2026-12-17

- New Databases page: connections per server, user and client, limits and suggested caps.
- Database access check shows what each database user can reach and flags access that is too broad.
- Agent updates go through Kubernetes with signed images, and can be restricted to signed images only.
- Secrets in config files and datasources are hidden before the manager stores or shows them.
- The manager metrics endpoint now requires sign-in.
- Better phone layouts, including landscape.

## 1.0.378 - 2026-12-14

- Call-in: pull a specific person into an incident, with push, SMS and phone call.
- Email server (SMTP or Amazon SES) is set in Settings, under Integrations.
- Pod checks have a searchable run log, with a setting for how long it is kept.
- Agent update and roll back from the Agents list.
- Much lower agent CPU and network use.
- Read-only users no longer see secret values in checks and URLs.

## 1.0.371 - 2026-12-09

- Lower database load when saving check results.

## 1.0.368 - 2026-12-06

- TCP and DNS monitor checks.
- Import monitors from UptimeRobot, Better Stack, Pingdom, StatusCake and Grafana Cloud Synthetic Monitoring.
- Push monitors are renamed to Heartbeats.

## 1.0.367 - 2026-12-03

- The authenticator app entry includes the cluster name.

## 1.0.364 - 2026-12-02

- Secret environment, annotation and label values are hidden in the change history.
- Phone enrollment for the secure tunnel; QR profiles need administrator approval.
- Much lower manager database load.

## 1.0.361 - 2026-12-02

- Charts carry descriptions and icons for Artifact Hub.

## 1.0.343 - 2026-11-27

- Stable update channel with a prefilled upgrade command.
- Monitor bars show confirmed incidents in red and unconfirmed failures in amber.
- Cloudflare insight for a traffic surge from one client or network.

## 1.0.336 - 2026-11-27

- The What's new popup stays dismissed for read-only users.

## 1.0.333 - 2026-11-26

- Health checks can use environment variable references.
- Trusting a browser is remembered per user.
- The tunnel stays on when manager replicas start together.
- The owner sets the longest time window the AI assistant connection can read.

## 1.0.332 - 2026-11-26

- Fixed a failing last step of the manager chart install.

## 1.0.330 - 2026-11-25

- The policy chart installs on a clean cluster before the manager exists.

## 1.0.329 - 2026-11-25

- One-command agent injection, and a guided setup wizard with copyable commands.
- Cloud provider detection, with Azure and Google databases and registries found automatically.
- Amazon ECR and RDS access using the manager's cloud identity.

## 1.0.328 - 2026-11-25

- Sign-in survives switching between manager replicas, and the tunnel keeps a client on one replica.
- Simpler first sign-in with a setup code and authenticator.

Earlier releases have no notes.
