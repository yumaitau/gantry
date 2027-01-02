import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // Navigation and app shell
  // ---------------------------------------------------------------------------
  {
    slug: 'console-navigation',
    group: 'Console reference',
    title: 'Navigation and app shell',
    summary:
      'The frame around every signed-in console page: the left navigation rail, the top bar, the user menu, the notice that live updates have stopped, and toasts. Also lists every console route and what happens when a session expires.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The app shell wraps every signed-in page. It contains the left navigation rail, the top bar (global search, **Docs**, theme toggle, user menu), the notice that live updates have stopped, and the toast area. It also decides what to show before sign-in: a connection check, the sign-in page, or an API error panel.',
          'Three routes sit outside the shell and work without a session: `/docs` and `/docs/:slug` (this Knowledge Centre) and `/share/:token` (the external share recipient page). Every other route goes through the session gate.',
        ],
      },
      {
        id: 'session-gate',
        heading: 'Start-up and session gate',
        paragraphs: [
          'On first load the console calls `GET /api/v4/user/whoami/`. The result decides what you see:',
        ],
        table: {
          headers: ['whoami result', 'What is shown'],
          rows: [
            { cells: ['Pending', 'Full-screen spinner with the text Connecting to Gantry…'] },
            { cells: ['`200`', 'The signed-in shell with the requested page.'] },
            {
              cells: [
                '`401` or `403`',
                'The sign-in page. The URL does not change; after you sign in, the same URL loads.',
              ],
            },
            {
              cells: [
                'Any other error (network failure, `5xx`)',
                'A Gantry cannot be reached panel with the error message. It repeats the `whoami` call every 10 seconds, or at Try now. After too many requests from one network address, it says so instead.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'If a page crashes',
          body: 'If a page throws an error while rendering, it is replaced by a Runtime error panel ("This view encountered an error") showing the message, with Return to Dashboard and Reload Page buttons.',
        },
      },
      {
        id: 'routes',
        heading: 'Route list',
        paragraphs: [
          'Every console route. Routes with a parameter (such as `:sid`) are opened from links inside the console. Any unknown URL redirects to `/`.',
        ],
        table: {
          headers: ['Route', 'Page', 'Access'],
          rows: [
            { cells: ['`/`', 'Overview', 'Signed in'], actionLabel: 'Open', actionTo: '/' },
            {
              cells: ['`/clean` (optional `?policy=<name>`)', 'Clean file', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/clean',
            },
            {
              cells: ['`/gatekeeper` (optional `?tab=<tab>`)', 'Gatekeeper', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/gatekeeper',
            },
            {
              cells: ['`/transfers` (optional `?tab=<tab>` or `?id=<transfer_id>`)', 'Transfers', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/transfers',
            },
            {
              cells: ['`/drives` (optional `?id=<import_id>` or `?tab=stations`)', 'Drives', 'Signed in, Stations for administrators'],
              actionLabel: 'Open',
              actionTo: '/drives',
            },
            { cells: ['`/station#<code>`', 'Make this computer a station for visitors', 'Anyone with the link'] },
            { cells: ['`/submit`', 'Submit', 'Signed in'], actionLabel: 'Open', actionTo: '/submit' },
            {
              cells: ['`/submissions` (optional `?q=…&verdict=…`)', 'Submissions', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/submissions',
            },
            { cells: ['`/storage`', 'Storage', 'Signed in'], actionLabel: 'Open', actionTo: '/storage' },
            { cells: ['`/look-back`', 'Look back', 'Approvers, auditors, and administrators'], actionLabel: 'Open', actionTo: '/look-back' },
            { cells: ['`/hunt`', 'Hunt', 'Signed in'], actionLabel: 'Open', actionTo: '/hunt' },
            { cells: ['`/submission/:sid`', 'Submission detail', 'Signed in'] },
            { cells: ['`/submission/:sid/:sha256`', 'Submission detail with a file pre-selected', 'Signed in'] },
            { cells: ['`/submission/detail/:sid`', 'Alias of `/submission/:sid`', 'Signed in'] },
            { cells: ['`/submission/detail/:sid/:sha256`', 'Alias of `/submission/:sid/:sha256`', 'Signed in'] },
            {
              cells: ['`/alerts` (optional `?id=<alert_id>`, `?q=…&status=…&priority=…&verdict=…`)', 'Alerts', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/alerts',
            },
            {
              cells: ['`/search` (optional `?q=…&index=…`)', 'Search', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/search',
            },
            {
              cells: ['`/manage/policies` (optional `?policy=<name>`)', 'Policies', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/policies',
            },
            { cells: ['`/manage/services`', 'Services', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/services' },
            {
              cells: ['`/manage/signatures`', 'Signatures', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/signatures',
            },
            {
              cells: ['`/manage/heuristics`', 'Heuristics', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/heuristics',
            },
            {
              cells: ['`/manage/workflows`', 'Workflows', 'Signed in'],
              actionLabel: 'Open',
              actionTo: '/manage/workflows',
            },
            { cells: ['`/manage/badlist`', 'Badlist', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/badlist' },
            { cells: ['`/manage/safelist`', 'Safelist', 'Signed in'], actionLabel: 'Open', actionTo: '/manage/safelist' },
            { cells: ['`/status` (optional `?tab=<tab>`)', 'System status', 'Signed in'], actionLabel: 'Open', actionTo: '/status' },
            {
              cells: ['`/admin/users` (optional `?tab=sign-on`)', 'Users', 'Signed in and administrator'],
              actionLabel: 'Open',
              actionTo: '/admin/users',
            },
            { cells: ['`/account`', 'Account', 'Signed in'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['`*` (anything else)', 'Redirects to `/`', 'Signed in'] },
            { cells: ['`/docs`, `/docs/:slug`', 'Knowledge Centre', 'Public'], actionLabel: 'Open', actionTo: '/docs' },
            { cells: ['`/share/:token`', 'External share recipient page', 'Public'] },
          ],
        },
      },
      {
        id: 'admin-guard',
        heading: 'Admin-only pages and the route guard',
        paragraphs: [
          'Only `/admin/users` is guarded in the browser. A non-administrator who opens it sees a panel headed Access restricted with `403`, the heading Administrator access required, the text "This page is restricted to administrator accounts." and a Back to overview button.',
        ],
        callout: {
          tone: 'info',
          title: 'Admin-only controls are hidden from other users',
          body: 'Services, Signatures, Workflows, Badlist, Safelist and the file inspector render for every user, but only administrators see their write controls (on Badlist and Safelist the Enabled switch is shown but disabled). Watched folders on Transfers is shown to every user, but its calls fail with `403 Administrator privileges required` for others than administrators.',
        },
      },
      {
        id: 'left-rail',
        heading: 'Left navigation rail',
        paragraphs: [
          'The Gantry logo at the top links to `/`. Below it are four sections. On larger screens, Search, Account, and Documentation are only in the top bar. The current page’s item is highlighted; Overview is highlighted only on `/` itself, while other items stay highlighted on their sub-paths.',
        ],
        table: {
          headers: ['Section', 'Item', 'Route', 'Visible to'],
          rows: [
            { cells: ['Clean & transfer', 'Clean file', '`/clean`', 'Everyone'], actionLabel: 'Open', actionTo: '/clean' },
            { cells: ['Clean & transfer', 'Gatekeeper', '`/gatekeeper`', 'Everyone'], actionLabel: 'Open', actionTo: '/gatekeeper' },
            { cells: ['Clean & transfer', 'Transfers', '`/transfers`', 'Everyone'], actionLabel: 'Open', actionTo: '/transfers' },
            { cells: ['Clean & transfer', 'Drives', '`/drives`', 'Everyone'], actionLabel: 'Open', actionTo: '/drives' },
            { cells: ['Clean & transfer', 'Policies', '`/manage/policies`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/policies' },
            { cells: ['Triage', 'Overview', '`/`', 'Everyone'], actionLabel: 'Open', actionTo: '/' },
            { cells: ['Triage', 'Submit', '`/submit`', 'Everyone'], actionLabel: 'Open', actionTo: '/submit' },
            { cells: ['Triage', 'Submissions', '`/submissions`', 'Everyone'], actionLabel: 'Open', actionTo: '/submissions' },
            { cells: ['Triage', 'Storage', '`/storage`', 'Everyone'], actionLabel: 'Open', actionTo: '/storage' },
            { cells: ['Triage', 'Alerts', '`/alerts`', 'Everyone'], actionLabel: 'Open', actionTo: '/alerts' },
            { cells: ['Triage', 'Look back', '`/look-back`', 'Approvers, auditors, administrators'], actionLabel: 'Open', actionTo: '/look-back' },
            { cells: ['Triage', 'Search', '`/search`', 'Everyone, on small screens'], actionLabel: 'Open', actionTo: '/search' },
            { cells: ['Detection', 'Services', '`/manage/services`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/services' },
            { cells: ['Detection', 'Signatures', '`/manage/signatures`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/signatures' },
            { cells: ['Detection', 'Hunt', '`/hunt`', 'Everyone'], actionLabel: 'Open', actionTo: '/hunt' },
            { cells: ['Detection', 'Heuristics', '`/manage/heuristics`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/heuristics' },
            { cells: ['Detection', 'Workflows', '`/manage/workflows`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/workflows' },
            { cells: ['Detection', 'Badlist', '`/manage/badlist`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/badlist' },
            { cells: ['Detection', 'Safelist', '`/manage/safelist`', 'Everyone'], actionLabel: 'Open', actionTo: '/manage/safelist' },
            { cells: ['System', 'Status', '`/status`', 'Everyone'], actionLabel: 'Open', actionTo: '/status' },
            { cells: ['System', 'Users', '`/admin/users`', 'Administrators only'], actionLabel: 'Open', actionTo: '/admin/users' },
            { cells: ['System', 'Account', '`/account`', 'Everyone, on small screens'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['System', 'Documentation', '`/docs`', 'Everyone, on small screens'], actionLabel: 'Open', actionTo: '/docs' },
          ],
        },
        bullets: [
          'Not updating (bottom of the rail, linked to `/status`): shown only while the event socket is cut off, and not when the rail is collapsed. The tooltip is "New results do not show up by themselves until the connection is back".',
          'Collapse button (large screens only): narrows the rail to icons, with each label as a tooltip. The tooltip changes between Collapse sidebar and Expand sidebar. The collapsed state is not saved and resets on reload.',
          'On screens narrower than `lg` the rail is a drawer. Open it with the Toggle navigation (menu) button in the top bar; close it with Close navigation (X), the backdrop, Esc, or by choosing an item.',
        ],
      },
      {
        id: 'top-bar',
        heading: 'Top bar and user menu',
        bullets: [
          'Toggle navigation button (small screens only).',
          'Global search field, placeholder `Search Gantry…`, with a `/` key hint on wider screens.',
          'Docs link to `/docs` (hidden on the smallest screens).',
          'Theme toggle (sun or moon icon; tooltip Switch to light theme or Switch to dark theme).',
          'User menu button: a circle with the first two letters of your username in upper case, then your display name on medium and wider screens.',
        ],
        table: {
          headers: ['User menu element', 'Shown when', 'Action'],
          rows: [
            { cells: ['Display name, then `@username`', 'Always', '—'] },
            { cells: ['` (no sign-in)` after the username', 'Server runs with `--no-auth`', '—'] },
            { cells: ['Account', 'Always', 'Opens `/account`.'], actionLabel: 'Open', actionTo: '/account' },
            { cells: ['Sign out', 'Not in `--no-auth` mode', 'Signs out.'] },
          ],
        },
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Nav items', 'See the rail table', 'Client-side navigation.'] },
            {
              cells: [
                'Global search (Enter)',
                'Empty',
                'Opens `/search?q=<trimmed query>`, or `/search` if blank. No index is passed, so Search opens on the All tab. A blank query still navigates.',
              ],
            },
            {
              cells: [
                '`/` shortcut',
                '—',
                'Focuses the global search field. Ignored while typing in an input, textarea, select or editable element, or when Ctrl, Cmd or Alt is held.',
              ],
            },
            {
              cells: [
                'Esc',
                '—',
                'Closes the user menu and the mobile drawer. Open dialogs also close, except a confirmation dialog whose action is running.',
              ],
            },
            { cells: ['Docs', '—', 'Opens `/docs`.'] },
            {
              cells: [
                'Theme toggle',
                '`light` (default) or `dark`',
                'Switches theme and saves it in the browser (`localStorage` key `gantry.theme`).',
              ],
            },
            { cells: ['User menu', 'Closed', 'Opens the dropdown. Closes on an outside click, Esc, or choosing an item.'] },
            {
              cells: [
                'Sign out',
                '—',
                'Calls `POST /api/v4/auth/logout/`, then shows the sign-in page. Errors from the logout call are ignored.',
              ],
            },
            { cells: ['Collapse / Expand sidebar', 'Expanded', 'Local to this page load; not saved.'] },
            { cells: ['Not updating', 'Shown only while the event socket is cut off', 'Opens `/status`.'] },
            { cells: ['Toast Dismiss notification (X)', '—', 'Removes that toast.'] },
          ],
        },
      },
      {
        id: 'toasts-stream',
        heading: 'Toasts and the live event stream',
        paragraphs: [
          'Success, error and info messages appear at the bottom right. Each closes by itself after 4.5 seconds, and at most five are shown; a new toast pushes out the oldest.',
          'The shell opens one WebSocket to `/api/v4/ws/events` for the whole session. Overview reloads its data on every event, Submissions on events about submissions, and Alerts on events about alerts, each at most once every 2 seconds. The server heartbeat, which is sent every 5 seconds by default, does not reload anything. Other pages do not listen to the stream.',
          'Reconnects back off exponentially: 1 s, 2 s, 4 s and so on, capped at 15 s, plus up to 0.5 s of random jitter. The server re-checks the session every 5 seconds and closes the socket if the session is no longer valid.',
        ],
      },
      {
        id: 'flow-move',
        heading: 'Flow: move between pages',
        steps: [
          {
            title: 'Choose a page in the left rail',
            body: 'Click an item. On a small screen, open the drawer with the menu button first. The page opens and its item is highlighted.',
          },
          {
            title: 'If you land somewhere unexpected',
            body: 'A non-administrator opening `/admin/users` directly sees the Access restricted panel; use Back to overview. An unknown URL redirects to `/`.',
          },
        ],
      },
      {
        id: 'flow-search',
        heading: 'Flow: search from anywhere',
        steps: [
          {
            title: 'Focus the search field',
            body: 'Press `/` (when you are not typing in a field) or click the search field in the top bar.',
          },
          {
            title: 'Enter a query and press Enter',
            body: 'Type a hash, keyword or Lucene query. Search opens with the query on the All tab. If the Lucene syntax is invalid, Search shows an error toast with the server’s message, for example `unexpected token at position …`.',
            actionLabel: 'Open Search',
            actionTo: '/search',
          },
        ],
      },
      {
        id: 'flow-theme',
        heading: 'Flow: change theme',
        steps: [
          {
            title: 'Click the sun or moon icon',
            body: 'The theme changes at once and is saved for this browser. It applies to every Gantry page in the browser. The sign-in page, Knowledge Centre, share page and Account → Theme have the same control.',
          },
        ],
      },
      {
        id: 'flow-sign-out',
        heading: 'Flow: sign out',
        steps: [
          {
            title: 'Open the user menu',
            body: 'Click your initials at the top right. In `--no-auth` mode there is no Sign out item.',
          },
          {
            title: 'Click Sign out',
            body: 'The server deletes the session, the `gantry_session` cookie is cleared, and the sign-in page appears at the current URL. Signing in again returns you to that URL. If the server could not be reached, the console still shows the sign-in page, but the session cookie may stay valid until it expires.',
          },
        ],
      },
      {
        id: 'session-expiry',
        heading: 'Session expiry',
        paragraphs: [
          'Sessions last 12 hours, or as long as `GANTRY_SESSION_HOURS` says. The cookie is `HttpOnly; SameSite=Lax`, and `Secure` over HTTPS. A session can also end early after a password change, account disablement or removal of admin rights.',
        ],
        steps: [
          {
            title: 'The console does not notice straight away',
            body: 'There is no global `401` handler; the session is checked only at page load and after sign-in.',
          },
          {
            title: 'Calls from the open page start failing',
            body: 'Most pages show an error toast such as `Authentication required` or `User account is disabled`. Some pages ignore failed background loads.',
          },
          {
            title: 'The event stream drops',
            body: 'Within about 5 seconds the server closes the event socket. Reconnects are rejected, so Not updating stays at the bottom of the rail.',
          },
          {
            title: 'Reload the page',
            body: '`whoami` returns `401` and the sign-in page appears at the same URL.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading (initial)', 'Connecting to Gantry…'] },
            { cells: ['API unreachable', 'Gantry cannot be reached, the error message, Try now'] },
            { cells: ['Unauthenticated', 'Sign-in page'] },
            { cells: ['Permission denied (`/admin/users` as non-admin)', 'Access restricted / `403` / Administrator access required'] },
            { cells: ['Render error', 'Runtime error panel with Return to Dashboard and Reload Page'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/user/whoami/`: current user, `is_admin`, `no_auth` and the classification definition (any signed-in user).',
          '`POST /api/v4/auth/logout/`: delete the session and clear the cookie (no authentication required).',
          '`GET /api/v4/ws/events` (WebSocket): live events and heartbeat, filtered to your clearance; the Origin header is checked (any signed-in user).',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Sign in
  // ---------------------------------------------------------------------------
  {
    slug: 'console-sign-in',
    group: 'Console reference',
    title: 'Sign in',
    summary:
      'The sign-in page: password sign-in, the TOTP or recovery-code second step, every error message, the first sign-in on a new server, and single sign-on.',
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The sign-in page appears whenever `GET /api/v4/user/whoami/` returns `401` or `403`. It has no route of its own: it replaces the page at whatever URL you opened, and after you sign in that page loads. It handles password sign-in and the second step for TOTP or a recovery code.',
          'In `--no-auth` lab mode, `whoami` always succeeds as `admin`, so this page never appears.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Theme toggle (fixed, top right).',
          'Gantry logo and the word Gantry.',
          'A card headed Sign in.',
          'An error box, shown only when there is an error.',
          'Username and Password fields.',
          'After the server asks for MFA: a divider, then the Authenticator code (or Recovery code) field with a switch link and help text.',
          'Submit button: Sign in, Verify and sign in, or Signing in… while the request runs.',
          'A button for each identity provider, and a Documentation link to `/docs`.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Username',
                'Empty',
                'Sent trimmed as `user`. Matching is case-sensitive. Blank: "Enter both username and password." Over 256 bytes: `Username exceeds maximum allowed length of 256 bytes`.',
              ],
            },
            {
              cells: [
                'Password',
                'Empty; placeholder `Enter password`',
                'Sent as typed (not trimmed). Over 1024 bytes: `Password exceeds maximum allowed length of 1024 bytes`. Typing in this field while the MFA step is showing hides the MFA step and clears the code.',
              ],
            },
            {
              cells: [
                'Authenticator code',
                'Placeholder `123456`; numeric keypad; autofocused',
                'Whitespace is removed and the code is sent as `totp_code`. The server accepts exactly 6 digits within ±1 time step (30 s) and rejects a step it has already accepted. Blank: "Enter your 6-digit authenticator code."',
              ],
            },
            {
              cells: [
                'Recovery code',
                'Placeholder `XXXX-XXXX-XXXX`',
                'Sent trimmed as `recovery_code`. Spaces, hyphens and letter case are ignored. Each code works once. Blank: "Enter one of your single-use recovery codes."',
              ],
            },
            {
              cells: [
                'Use recovery code / Use 6-digit code',
                'Starts on the 6-digit code',
                'Switches the MFA field type and clears the code and any error.',
              ],
            },
            {
              cells: [
                'Sign in / Verify and sign in',
                'Shows Signing in… and is disabled while running',
                'Calls `POST /api/v4/auth/login/` with `{ user, password, totp_code?, recovery_code? }`, then `GET /api/v4/user/whoami/`.',
              ],
            },
            { cells: ['Theme toggle', '`light` / `dark`', 'Switches theme (saved in `localStorage` `gantry.theme`).'] },
            { cells: ['Documentation', '—', 'Opens `/docs` without signing in.'] },
          ],
        },
      },
      {
        id: 'errors',
        heading: 'Server error messages',
        paragraphs: ['These appear in the red error box exactly as the server returns them:'],
        table: {
          headers: ['Message', 'Cause'],
          rows: [
            { cells: ['`Username and password are required`', 'A blank field (normally caught first by the page).'] },
            {
              cells: [
                '`Invalid username or password`',
                'Unknown user, wrong password, or a disabled account (the server does not say which). Also if the account changed while sign-in was in progress.',
              ],
            },
            {
              cells: [
                '`Too many failed login attempts; please wait before retrying`',
                'More than 60 failed attempts from one IP address, or 15 for one IP address and username, within 5 minutes. Also more than 1,000 attempts of any kind from one IP address.',
              ],
            },
            {
              cells: [
                '`Many people are signing in just now. Try again in a minute`',
                'Many people signed in at the same moment, and your turn did not come within 10 seconds (HTTP 503).',
              ],
            },
            {
              cells: [
                '`Invalid MFA verification or recovery code`',
                'Wrong, expired or already-used TOTP code, or an unknown or used recovery code.',
              ],
            },
            {
              cells: [
                '`Too many failed MFA attempts; please wait before retrying`',
                'More than 5 MFA attempts for one IP address and username within 5 minutes.',
              ],
            },
            {
              cells: [
                '`MFA verification code exceeds maximum allowed length`',
                'TOTP code over 32 bytes or recovery code over 64 bytes.',
              ],
            },
            {
              cells: [
                '`Network error — unable to reach Gantry server` (or the browser’s fetch error)',
                'Network failure.',
              ],
            },
          ],
        },
      },
      {
        id: 'flow-first-sign-in',
        heading: 'Flow: first sign-in (bootstrap administrator)',
        callout: {
          tone: 'info',
          title: 'Where the first password comes from',
          body: 'The bootstrap `admin` account uses `GANTRY_ADMIN_PASSWORD`. There is no built-in default password. If the variable is unset and the server binds to loopback only, Gantry writes a random password to `bootstrap-admin-password.txt` in the data directory; on any other bind address it refuses to start.',
        },
        steps: [
          {
            title: 'Open the console URL',
            body: 'Enter `admin` as the Username.',
          },
          {
            title: 'Enter the bootstrap password',
            body: 'Use the value of `GANTRY_ADMIN_PASSWORD`, or the contents of `bootstrap-admin-password.txt` if the server generated one.',
          },
          {
            title: 'Click Sign in',
            body: 'Success: the server creates a session for 12 hours, sets the `gantry_session` cookie, records `auth.login` in the audit log, and the requested page loads. Failure: `Invalid username or password`; check the deployment’s bootstrap password.',
          },
          {
            title: 'Secure the account',
            body: 'Change the password and set up two-factor authentication, both on Account.',
            actionLabel: 'Open Account',
            actionTo: '/account',
          },
        ],
      },
      {
        id: 'flow-password',
        heading: 'Flow: sign in with username and password',
        steps: [
          { title: 'Enter Username and Password', body: 'Those of your Gantry account.' },
          {
            title: 'Click Sign in or press Enter',
            body: 'Success: the console loads at the current URL. Failure: one of the server messages above appears in the error box. The password is kept so you can correct it and try again.',
          },
        ],
      },
      {
        id: 'flow-totp',
        heading: 'Flow: sign in with TOTP',
        steps: [
          { title: 'Enter your username and password', body: 'Click Sign in.' },
          {
            title: 'The MFA step appears',
            body: 'The server replies `401` with `mfa_required: true`. No error is shown; the Authenticator code field appears, focused, and the button changes to Verify and sign in.',
          },
          {
            title: 'Enter the 6-digit code',
            body: 'Use the current code from your authenticator app. Spaces are allowed and removed.',
          },
          {
            title: 'Click Verify and sign in',
            body: 'Success: the console loads. Wrong or reused code: `Invalid MFA verification or recovery code`; wait for the next code and try again. After 5 failures in 5 minutes: `Too many failed MFA attempts; please wait before retrying`. Editing the password field at this point hides the MFA step; click Sign in again to bring it back.',
          },
        ],
      },
      {
        id: 'flow-recovery',
        heading: 'Flow: sign in with a recovery code',
        steps: [
          { title: 'Reach the MFA step', body: 'Enter your username and password and click Sign in.' },
          {
            title: 'Click Use recovery code',
            body: 'The field becomes Recovery code with the help text "Enter one of the single-use recovery codes saved during enrollment."',
          },
          { title: 'Enter one unused code', body: 'Hyphens, spaces and letter case do not matter.' },
          {
            title: 'Click Verify and sign in',
            body: 'Success: the console loads and that code is used up. Failure: `Invalid MFA verification or recovery code` (wrong or already used). To go back, click Use 6-digit code.',
          },
          {
            title: 'If you have no codes and no authenticator',
            body: 'An administrator must reset it: Users, the pencil on your row, then Reset next to Two-factor authentication.',
          },
        ],
      },
      {
        id: 'flow-sso',
        heading: 'Single sign-on',
        steps: [
          {
            title: 'Click Continue with your provider',
            body: 'There is one button for each provider that an administrator has set up under Users → Single sign-on. Gantry uses the tenant ID to open the Microsoft sign-in page.',
          },
          {
            title: 'Sign in there',
            body: 'The provider sends you back, and the console opens with the roles and clearance that your groups give you.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'If it does not work',
          body: 'If you see "Check the Entra ID SAML configuration and signing certificate", ask an administrator to check the connection and `auth.saml.start` in the audit log. If Microsoft sends you back to Gantry, check `auth.saml.callback` for verification errors or `auth.saml.login` for account decisions.',
        },
      },
      {
        id: 'signed-out',
        heading: 'Being signed out',
        paragraphs: [
          'You are signed out after 15 minutes without activity, or 12 hours after signing in, and the sign-in page says so. An administrator can change both with `GANTRY_SESSION_IDLE_MINUTES` and `GANTRY_SESSION_HOURS`.',
          'Moving the mouse or typing counts as activity, and so does another Gantry tab you are using. A page refreshing itself does not. Anything typed but not saved is lost.',
        ],
      },
      {
        id: 'flow-unreachable',
        heading: 'Flow: recover from Gantry cannot be reached',
        steps: [
          {
            title: 'Check the server',
            body: 'This panel appears instead of the sign-in page when `whoami` fails with anything other than `401` or `403`. Make sure the server is running and reachable.',
          },
          {
            title: 'Click Try now',
            body: 'If the server responds, the sign-in page or the console appears.',
          },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Checking session', 'Connecting to Gantry…'] },
            { cells: ['Submitting', 'The button reads Signing in… and is disabled'] },
            { cells: ['MFA required', 'Authenticator code field and Verify and sign in'] },
            { cells: ['Error', 'Red box with the message'] },
            { cells: ['API unreachable', 'Gantry cannot be reached'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`POST /api/v4/auth/login/`: password and optional `totp_code` or `recovery_code`. Returns `{ username, privileges, session_duration }` and sets `gantry_session` (no authentication; 8 KiB body limit).',
          '`GET /api/v4/user/whoami/`: session check (any signed-in user).',
          '`GET /api/v4/auth/sso/providers`: enabled SSO providers (no authentication; administrators also see disabled ones).',
          '`GET /api/v4/auth/saml/{id}/authorize` begins Microsoft Entra ID SAML sign-in.',
          '`POST /api/v4/auth/saml/acs` verifies the signed response and creates a session.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Overview (dashboard)
  // ---------------------------------------------------------------------------
  {
    slug: 'console-overview',
    group: 'Console reference',
    title: 'Overview (dashboard)',
    summary:
      'The landing page after sign-in: the most recent submissions, the newest alerts, and the Quick scan drop zone.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'Any signed-in user can open Overview. All data is filtered to your classification clearance.',
        ],
      },
      {
        id: 'header',
        heading: 'Header',
        paragraphs: [
          'Title Overview, a Refresh button (its icon spins during the first load) and a Submit file button that opens `/submit`.',
          'Approvers and administrators see above the lists what waits for them: files and mails to decide about, and approved mails that have not arrived. Administrators also see system alerts at the top, including open peer access for HTTP, ICAP, or SMTP, missing antivirus, low disk space, expiring certificates, and audit log or backup problems.',
        ],
      },
      {
        id: 'recent-submissions',
        heading: 'Recent submissions',
        paragraphs: [
          'The table lists the 12 most recent submissions, newest first. The header has an All submissions → link. Columns: Verdict (the verdict with its score), Name (the description, else the first file name, else the SID) and Submitted (relative time). After the name: Analysing while the scan runs, Error if it failed, or 1 service failed / <n> services failed. Click a row to open the submission. There are no filters, sorting controls or paging.',
          'The verdict follows from the score:',
        ],
        table: {
          headers: ['Tier', 'Score'],
          rows: [
            { cells: ['Critical', '1000 or more'] },
            { cells: ['Malicious', '500–999'] },
            { cells: ['Suspicious', '100–499'] },
            { cells: ['Info', '0–99'] },
            { cells: ['Safe', 'Below 0'] },
          ],
        },
      },
      {
        id: 'services-alerts',
        heading: 'Active alerts',
        paragraphs: [
          'The header has an All alerts → link. The panel shows the 5 newest alerts, whatever their status. Each row shows the file name or alert ID, a verdict, a classification badge and a relative time, and opens `/alerts?id=<alert_id>`.',
        ],
      },
      {
        id: 'quick-scan',
        heading: 'Quick scan',
        paragraphs: [
          'Header Quick scan with a More options → link to `/submit`. The drop zone reads "Drop files here" and has a Choose files button.',
          'Quick scan sends one `bin` part per file plus a description `Quick scan: <names>`. Everything else comes from your saved settings (classification, priority, TTL, deep scan, ignore cache) or server defaults. In particular no alert is asked for (one is still created if the score reaches the alert threshold), and all enabled services run. Use Submit for other options.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Refresh',
                '—',
                'Re-runs both loads. Failures are ignored and each panel keeps its previous data.',
              ],
            },
            { cells: ['Submit file', '—', 'Opens `/submit`.'], actionLabel: 'Open', actionTo: '/submit' },
            { cells: ['Submission rows', '—', 'Open `/submission/<sid>`.'] },
            { cells: ['All submissions →', '—', 'Opens `/submissions`.'], actionLabel: 'Open', actionTo: '/submissions' },
            { cells: ['All alerts →', '—', 'Opens `/alerts`.'], actionLabel: 'Open', actionTo: '/alerts' },
            { cells: ['Alert rows', '—', 'Open `/alerts?id=<alert_id>` with that alert’s drawer open.'] },
            { cells: ['More options →', '—', 'Opens `/submit`.'], actionLabel: 'Open', actionTo: '/submit' },
            {
              cells: [
                'Quick scan drop zone',
                'Multiple files',
                'Calls `POST /api/v4/submit/` (multipart). Server limits: at most 64 root files, and bodies over 100 MiB are rejected.',
              ],
            },
            { cells: ['Choose files', 'Multiple files', 'Same as the drop zone. Disabled while uploading.'] },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Live reloads',
          body: 'Overview reloads both lists when something happens on the server, at most once every 2 seconds.',
        },
      },
      {
        id: 'flow-quick-scan',
        heading: 'Flow: quick-scan files',
        steps: [
          {
            title: 'Drop files or click Choose files',
            body: 'Drag one or more files onto the Quick scan zone, or select them with Choose files.',
          },
          {
            title: 'Wait for the upload',
            body: 'The zone shows a spinner and Submitting….',
          },
          {
            title: 'Review the result',
            body: 'Success: toast `Submitted <n> file(s) — SID <sid>`, then the submission detail page opens. Failure: an error toast with the server message (for example `Multipart submission exceeds maximum root file count (64)`), or `Quick upload failed`; you stay on Overview.',
          },
        ],
      },
      {
        id: 'flow-navigate',
        heading: 'Flow: open a submission or an alert',
        steps: [
          { title: 'Open a recent submission', body: 'Click a row in Recent submissions to open its detail page.' },
          { title: 'Jump to an alert', body: 'Click an alert in Active alerts. Alerts opens with that alert’s drawer open.' },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'The Refresh icon spins; both panels show their empty text until data arrives.'] },
            { cells: ['No submissions', '"No submissions yet. Drop a file to scan it."'] },
            { cells: ['No alerts', '"No active alerts."'] },
            {
              cells: [
                'Error',
                'No message. Each of the two loads fails independently and quietly; that panel stays empty.',
              ],
            },
            { cells: ['Uploading', 'Spinner, Submitting…, Choose files disabled'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        bullets: [
          '`GET /api/v4/submission/?rows=25&offset=0`: recent submissions (any signed-in user).',
          '`GET /api/v4/alert/?rows=5&offset=0`: recent alerts (any signed-in user).',
          '`POST /api/v4/submit/`: Quick scan upload (any signed-in user; API keys need `W`).',
          '`GET /api/v4/ws/events` (WebSocket, via the shell): triggers live reloads.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // System status
  // ---------------------------------------------------------------------------
  {
    slug: 'console-status',
    group: 'Console reference',
    title: 'System status',
    summary:
      'Whether Gantry and its scanners work, who may connect to HTTP, ICAP, and SMTP, where results are sent, the addresses for programs, and the audit log.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'See whether Gantry and its scanners work, what other systems it is connected to, and who did what. It is under **System → Status**. **Not updating** at the bottom of the side list also leads here.',
          '**Health** and **Connections** reload every 10 seconds.',
        ],
        callout: {
          tone: 'warn',
          title: 'If entries are missing from the audit log',
          body: 'If entries are missing from the audit log, an alert at the top says how many. The server log says what is missing. "The audit log cannot be written to, so no files are released." most often means that the disk of the server is full.',
        },
        table: {
          headers: ['Tab', 'What it has', 'Who'],
          rows: [
            {
              cells: [
                '**Health**',
                'The server, antivirus engines, and threat intelligence',
                'Everybody. Administrators also see storage, waiting files, the sandbox, and details of the engines, and can test them.',
              ],
            },
            {
              cells: [
                '**Connections**',
                'Who may connect, the web and mail gateways, where results go, and addresses for programs',
                'Everybody. **Who may connect** and **Results go to** are for administrators.',
              ],
            },
            { cells: ['**Audit log**', 'Who did what', 'Administrators, and auditors with the highest clearance'] },
          ],
        },
      },
      {
        id: 'health',
        heading: 'Health',
        table: {
          headers: ['Field', 'Meaning'],
          rows: [
            {
              cells: [
                '**Version**, **Running for**, **Storage used**, **Free disk space**',
                'Administrators see storage and free space separately. **Unknown** means a reading is unavailable. Check the data volume, directory permissions and free space on the host, then refresh. A successful storage total can be up to 30 seconds old.',
              ],
            },
            { cells: ['**Last good backup**', 'Only for administrators, if Gantry makes backups (`GANTRY_BACKUP_DIR`). If the last one failed, an alert at the top says why.'] },
            { cells: ['**Files waiting**', 'Only there when files wait to be scanned'] },
            { cells: ['**Sandbox**', '**On**, or in red **Off: files are opened in the server itself**'] },
          ],
        },
      },
      {
        id: 'antivirus-and-threat-intelligence',
        heading: 'Antivirus and threat intelligence',
        paragraphs: [
          '**Antivirus and threat intelligence** has a row for each engine that is set up, with its version and the age of its definitions if they are known.',
        ],
        bullets: [
          '**Does not answer** means that Gantry cannot reach it. **Does not answer, so files are held** means that nothing is let through until it does.',
          '**Test** tries it, and says how long it took and what it answered.',
        ],
      },
      {
        id: 'engines-that-are-not-set-up',
        heading: 'Engines that are not set up',
        paragraphs: [
          '**Not set up** opens a list of the others, for administrators with the environment variables that they need:',
        ],
        callout: {
          tone: 'info',
          title: 'Built in',
          body: 'The YARA scanner is built in and always on. Services says how often each service ran and failed.',
        },
        table: {
          headers: ['Engine', 'Settings'],
          rows: [
            {
              cells: [
                'ClamAV',
                '`GANTRY_CLAMD_ADDR` (and `GANTRY_CLAMAV_FAIL_CLOSED=true` to hold files when it does not answer)',
              ],
            },
            {
              cells: [
                'Microsoft Defender on this server',
                '`GANTRY_MDE_LOCAL_CMD` (and `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`)',
              ],
            },
            {
              cells: [
                'Microsoft Defender in the cloud',
                '`GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET`',
              ],
            },
            {
              cells: [
                'OPSWAT MetaDefender Core',
                '`GANTRY_METADEFENDER_CORE_URL` (and `GANTRY_METADEFENDER_CORE_API_KEY`)',
              ],
            },
            {
              cells: [
                'Antivirus products that speak ICAP',
                '`GANTRY_ICAP_AV_ENDPOINTS`, for example `eset=icap://host:1344/avscan`',
              ],
            },
            { cells: ['OPSWAT MetaDefender Cloud', '`GANTRY_METADEFENDER_API_KEY`'] },
            { cells: ['VirusTotal', '`GANTRY_VT_API_KEY`'] },
          ],
        },
      },
      {
        id: 'who-may-connect',
        heading: 'Who may connect',
        paragraphs: [
          'For administrators, on the **Connections** tab. Shows the bind address, who may connect, and what to check for **Web and API (HTTP)**, **Web gateway (ICAP)**, and **Mail gateway (SMTP)**.',
          'When an enabled service is open to any reachable client — because `networkPolicy.enabled` is `false`, a Helm peer list (`networkPolicy.from`, `networkPolicy.icapFrom`, `networkPolicy.smtpFrom`) is empty, a wildcard peer rule allows all clients, ICAP or SMTP listens on a non-loopback address without a peer list, or non-loopback HTTP runs with `--no-auth` or `GANTRY_METRICS_PUBLIC=true` — an alert banner appears at the top of **Overview** and **Status** and links to **Connections**. An authenticated non-loopback HTTP bind without Kubernetes `NetworkPolicy` metadata (such as inside Docker Compose behind a host loopback port bind) is shown here without an alert banner on **Overview**.',
        ],
        callout: {
          tone: 'warn',
          title: 'Cluster enforcement is not checked',
          body: 'When a service shows **Configured in NetworkPolicy**, Gantry is only reporting the configured peer rules. Gantry cannot check whether the cluster network plugin enforces `NetworkPolicy`. Verify enforcement directly in the cluster.',
        },
        table: {
          headers: ['Policy', 'What is shown', 'Alert banner', 'What to check'],
          rows: [
            { cells: ['`disabled`', '**Off**', 'No', '—'] },
            {
              cells: [
                '`loopback`',
                '**Only this machine (loopback)**',
                'No',
                'If a reverse proxy is in front, check who may reach the proxy.',
              ],
            },
            {
              cells: [
                '`network_open`',
                '**Every client that can reach this address**',
                'Yes for ICAP and SMTP, and for non-loopback HTTP with `--no-auth` or `GANTRY_METRICS_PUBLIC=true`; no for authenticated HTTP alone',
                'Gantry does not filter client IP addresses. Restrict access with a firewall, reverse proxy, or Kubernetes `NetworkPolicy`.',
              ],
            },
            {
              cells: [
                '`open`',
                '**Every client that can reach the service (empty peer list)**',
                'Yes',
                'Add allowed clients to `networkPolicy.from`, `networkPolicy.icapFrom`, or `networkPolicy.smtpFrom`.',
              ],
            },
            {
              cells: [
                '`policy_disabled`',
                '**Every client that can reach the service (NetworkPolicy is off)**',
                'Yes',
                'Set `networkPolicy.enabled` to `true` and add allowed clients to the peer list.',
              ],
            },
            {
              cells: [
                '`unrestricted_rule`',
                '**Every client that can reach the service (wildcard peer rule)**',
                'Yes',
                'Replace wildcard rules (such as `0.0.0.0/0` or an empty `namespaceSelector`) in the peer list.',
              ],
            },
            {
              cells: [
                '`network_policy`',
                '**Configured in NetworkPolicy (cluster enforcement not checked)** (or with rule count when supplied)',
                'Only for HTTP with `--no-auth` or `GANTRY_METRICS_PUBLIC=true`',
                'Gantry cannot check how wide the rules are, whether another `NetworkPolicy` allows more, or whether the cluster network plugin enforces them.',
              ],
            },
            {
              cells: [
                'Missing, `null`, or not known to the console',
                '**Unknown**',
                'Yes',
                'Reload the page, and check that the console and the server have the same version.',
              ],
            },
          ],
        },
      },
      {
        id: 'web-gateway-icap',
        heading: 'Web gateway (ICAP)',
        paragraphs: [
          'Only there if the gateway runs (`GANTRY_ICAP_BIND`). It is set up with environment variables, not here.',
          'The first line says whether uploads are checked for markings, words, and sensitive data. If it is red, marked files can leave over the web. Set `--icap-upload-policy` to check them.',
          'Below are the address, the CDR policy, and how many requests came in, were cleaned, and were blocked. **Not scanned** and **Errors** are only there if there are any. Files count as not scanned when an antivirus engine did not answer.',
        ],
      },
      {
        id: 'mail-gateway',
        heading: 'Mail gateway',
        paragraphs: [
          'Only there if the gateway runs (`--smtp-bind`). It says where mail goes, whether it arrives and leaves encrypted, and how many messages were delivered unchanged, delivered with something removed, held, and turned away since the last start. **Last problem** says why the newest mail did not arrive, if it was not held. Only administrators see that.',
        ],
      },
      {
        id: 'results-go-to',
        heading: 'Results go to',
        paragraphs: [
          'Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic. For administrators.',
        ],
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Name**', 'And the kind, **Paused** if it is off, and the last error'] },
            { cells: ['**Address**', 'Secrets are left out'] },
            { cells: ['**What is sent**', 'From which score on, and whether the audit log is sent too'] },
            {
              cells: [
                '**Sent**',
                'How many events. Below it, those that failed, those that are **waiting** to be sent again, and those that were **kept back for their marking**.',
              ],
            },
          ],
        },
      },
      {
        id: 'add-a-destination',
        heading: 'Add a destination',
        paragraphs: [
          'A destination cannot be changed. Delete it and add it again. **Delete** asks first. Events that still wait for it are lost, and its secret cannot be shown again. One that comes from an environment variable is back when Gantry restarts.',
        ],
        steps: [
          { title: 'Click Add destination and choose the Kind', body: '' },
          { title: 'Enter a Name', body: '' },
          {
            title: 'Choose which results are sent',
            body: '**Results from a score of** 500, the value at first, sends malicious files only, and 0 sends everything.',
          },
          {
            title: 'Tick Also send the audit log if you want that',
            body: 'It sends every entry, whatever the score, with account names and the addresses that people sign in from, but without file names.',
          },
          { title: 'Fill in the fields of the kind', body: 'See the table below.' },
          { title: 'Click Add destination, and then Test in its row', body: '' },
        ],
        table: {
          headers: ['Kind', 'What it needs'],
          rows: [
            {
              cells: [
                '**CEF Syslog**',
                '**Protocol**, **Syslog Host / IP**, and **Port** (6514 for TLS, otherwise 514). TLS also needs the **CA Certificate (PEM)** of the authority that issued the certificate of your syslog server. TCP and UDP are not encrypted, and UDP does not say whether an event arrived.',
              ],
            },
            {
              cells: [
                '**Splunk**',
                '**Splunk URL**, such as `https://splunk.internal:8088`, and the **HEC Token**. Without an **Index (optional)**, the default index of the token is used.',
              ],
            },
            {
              cells: [
                '**Microsoft Sentinel**',
                '**Target Webhook URL**: the address of the data collection rule in Azure Monitor. **Bearer Token (optional)**.',
              ],
            },
            {
              cells: [
                '**Elasticsearch**',
                'The URL of the cluster, or a file name that ends with `.ndjson`, `.jsonl`, or `.log`, which Gantry writes in its data folder. **Index / Data Stream Name** is `gantry-events` at first. **Elastic API Key (optional)**.',
              ],
            },
            {
              cells: [
                '**Webhook (JSON)**',
                '**Target Webhook URL**. The **Secret Header Value (optional)** is sent as `X-Gantry-Secret`, so that the receiver can check who is calling.',
              ],
            },
            { cells: ['**Microsoft Defender: block malicious files**', 'See below'] },
          ],
        },
      },
      {
        id: 'block-malicious-files-in-microsoft-defender',
        heading: 'Block malicious files in Microsoft Defender',
        paragraphs: [
          'This tells Defender for Endpoint the hashes of files that Gantry found malicious.',
          'Only files that analysis found malicious are sent. A transfer that a reviewer rejects, a file that a cleaning policy does not allow, a file on the safelist, and one whose alert was marked as not malicious are not.',
        ],
        table: {
          headers: ['Field', 'What to enter'],
          rows: [
            { cells: ['**MDE Geo Endpoint**', 'The region of your tenant. Australia at first.'] },
            {
              cells: [
                '**Entra ID Tenant ID**, **App Registration Client ID**',
                'The app registration needs the permission `Ti.ReadWrite.All`',
              ],
            },
            {
              cells: [
                '**Client Secret Env Var (recommended)**',
                'The variable of the server with the secret. Its name has to start with `GANTRY_MDE_`.',
              ],
            },
            { cells: ['**Inline Client Secret (optional)**', 'The secret itself, if you do not use a variable'] },
            { cells: ['**Indicator Action**', 'Block, block and quarantine, warn, or only log'] },
            { cells: ['**Expiration (days)**', 'How long Defender keeps each hash. 90 at first.'] },
          ],
        },
      },
      {
        id: 'what-is-kept-back',
        heading: 'What is kept back',
        paragraphs: [
          'Whatever the kind, events with a high marking are not sent: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. `GANTRY_SIEM_ALLOW_RESTRICTED=true` changes that.',
          '**If a destination does not answer,** Gantry keeps its newest 5,000 events, also across a restart, and sends them again, every 30 seconds at first and every 15 minutes at most. `GET /api/v4/system/sinks/{id}/dlq` lists them, and `POST …/dlq/replay` sends them at once.',
        ],
      },
      {
        id: 'addresses-for-programs',
        heading: 'Addresses for programs',
        paragraphs: ['Each with a button to copy it:'],
        table: {
          headers: ['Text', 'Address', 'Sign-in'],
          rows: [
            { cells: ['**Scan a file and wait for the verdict**', '`/api/v4/ingest/`', 'API key'] },
            { cells: ['**Tools for an AI assistant (MCP)**', '`/api/v4/mcp`', 'API key'] },
            { cells: ['**Description of the API (OpenAPI)**', '`/api/v4/openapi.json`', 'None'] },
            { cells: ['**Metrics (Prometheus)**', '`/metrics`', 'Administrator, unless `GANTRY_METRICS_PUBLIC=true`'] },
            { cells: ['**Whether the server is ready**', '`/readyz`', 'None'] },
          ],
        },
      },
      {
        id: 'audit-log',
        heading: 'Audit log',
        paragraphs: [
          'Newest first. An auditor needs the highest clearance too, because entries can name files of any classification.',
          'To check that nobody altered the log, or to export it, use `GET /api/v4/system/audit/verify` and `GET /api/v4/system/audit/export?format=json`.',
        ],
        bullets: [
          '**Show entries with** finds a text anywhere in an entry: a person, a partner, a file, the ID of a transfer, or an action, such as `auth` for everything about signing in.',
          'Check **CSV and table** for the search in use. Select the × beside it to clear the search. **Download CSV** saves the entries that you searched for, or all, as a table, for whoever has to show what happened.',
          'Click a row for its details: the exact time with the time zone, the number of the entry, and what else was recorded. For a changed setting, it has each field with its value before and after. That a secret changed is shown, but not what it was.',
          'What was refused or went wrong is red.',
          '**Load older entries** goes further back. Entries that are written in the meantime wait behind **Show … new entries**, so that rows stay in place while you read.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/system/status`, `/api/v4/system/icap`, `/api/v4/system/smtp`, `/api/v4/av/health`: for everybody, with less for those who are not administrators (`network_access` is included in `/api/v4/system/status` for administrators only)',
          '`POST /api/v4/av/test`: test an engine',
          '`GET`, `POST /api/v4/system/sinks`, `DELETE /api/v4/system/sinks/{id}`, `POST /api/v4/system/sinks/{id}/test`: destinations. The API also takes `sourcetype` and `source` for Splunk, and `token_url` for Defender.',
          '`GET /api/v4/system/audit?limit=&offset=&action=`: the audit log',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Users
  // ---------------------------------------------------------------------------
  {
    slug: 'console-users',
    group: 'Console reference',
    title: 'Users',
    summary:
      'Create, change, and delete accounts, and let people sign in through your identity provider. For administrators.',
    primaryAction: { label: 'Open Users', to: '/admin/users' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Create, change, and delete accounts, and let people sign in through your identity provider. Others do not see the page in the menu, and get **Access restricted** if they open its address.',
          'If the server needs a second factor (`GANTRY_REQUIRE_MFA`) and you did not use one, the page says "Sign in with a second factor to change accounts.", and accounts cannot be changed.',
        ],
      },
      {
        id: 'accounts',
        heading: 'Accounts',
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Username**', 'With **Disabled** if the account is not active'] },
            { cells: ['**Name**', 'And the email address'] },
            { cells: ['**Clearance**', 'The highest marking that they can see'] },
            {
              cells: [
                '**Roles**',
                '`Administrator`, `Approver`, `Auditor`, or `Analyst` for none of these. Hover for all roles that are stored. A date below them says when they end.',
              ],
            },
            { cells: ['**Signs in with**', '`Password and code`, `Password only`, or `Single sign-on`'] },
            { cells: ['**Last sign-in**', '`Never` if they have not signed in yet'] },
          ],
        },
      },
      {
        id: 'create-an-account',
        heading: 'Create an account',
        steps: [
          { title: 'On the tab Accounts, click Create user', body: '' },
          {
            title: 'Enter a Username',
            body: 'Its spelling cannot be changed later, and the name of a deleted account cannot be used again.',
          },
          { title: 'Enter a Name and Email if you like', body: 'Without a name, the username is shown.' },
          { title: 'Choose the Clearance', body: 'They cannot see anything that has a higher marking.' },
          {
            title: 'Tick the roles that they need',
            body: 'Without any of these, they are an analyst: they can submit files and see what their clearance allows.',
          },
          {
            title: 'Enter a First password, and give it to them in a safe way',
            body: '**Ask for a new password at first sign-in** is ticked: until they have chosen one, they can do nothing else.',
          },
          { title: 'Click Create user at the end of the form', body: '' },
        ],
        table: {
          headers: ['Role', 'What it allows'],
          rows: [
            { cells: ['**Administrator**', 'Change every setting and account, and review transfers'] },
            { cells: ['**Approver**', 'Approve or reject transfers that somebody else submitted'] },
            {
              cells: [
                '**Auditor**',
                'See all transfers and, with the highest clearance, the audit log. Not approve.',
              ],
            },
          ],
        },
      },
      {
        id: 'edit-an-account',
        heading: 'Edit an account',
        paragraphs: [
          'Click the pencil. **New password (optional)** can stay empty.',
          'The last active administrator cannot lose the role: `This is the only active administrator; promote another user first`. The last one who signs in without Entra ID cannot lose it either, be turned off or be deleted. Make another one first, with a password.',
          '**End link** is for somebody who has another object ID in Entra ID now, or if the wrong person was linked. Nobody can sign in with the account until you link it again or give it a password.',
        ],
        callout: {
          tone: 'warn',
          title: 'Some changes sign people out',
          body: 'If a change takes something away or sets a password, Gantry asks first (**Save and sign out**): they are signed out everywhere, their API keys are deleted, their share links stop working, and workflows that they made are turned off.',
        },
        bullets: [
          'With `GANTRY_CONFIRM_ROLES_DAYS`, administrators, approvers, and auditors lose their roles on the date below them. Click **Confirm** if somebody still needs them. You cannot confirm your own.',
          'If this server needs passkeys, **Make a code for a passkey** gives a code with which they can add one within a day. Give it to them in person.',
          '**Reset**, next to **Two-factor authentication**, is for somebody who lost their device. Check first that it is really them who is asking. They are signed out, their API keys are deleted, and they can sign in with only their password until they set it up again.',
          'Untick **Account is active** to keep somebody out. Their files and history stay. When they try to sign in, Gantry says that the username or password is wrong.',
          'Your own account only has the name and email here, so that nobody locks themselves out. Change your password on Account.',
        ],
      },
      {
        id: 'delete-an-account',
        heading: 'Delete an account',
        paragraphs: [
          'Click the bin, then **Delete user**. They are signed out, and their API keys stop working. It cannot be undone, and the username can never be used again. You cannot delete your own account.',
        ],
      },
      {
        id: 'not-on-this-page',
        heading: 'Not on this page',
        paragraphs: [
          'Clearances with caveats or groups, and the groups of a user. Set them through the API as an administrator, for example with `POST /api/v4/user/{username}` and `{"classification": "SECRET//REL AUS, NZ"}`. Only the fields that you send change.',
        ],
      },
      {
        id: 'single-sign-on',
        heading: 'Single sign-on',
        paragraphs: [
          'Microsoft Entra ID SAML is the only SSO option. Local accounts retain their keys. Gantry does not start after an upgrade while an OpenID Connect sign-in of 0.1.5 or older is in use, until `GANTRY_RETIRE_OIDC_SIGN_IN=true` is set. Then retired OIDC accounts lose their sessions and API keys.',
        ],
      },
      {
        id: 'add-a-provider',
        heading: 'Add a provider',
        paragraphs: [
          'Keep a local administrator signed in while you test. Previous providers are inactive. Accounts are never linked by name or email.',
        ],
        steps: [
          {
            title: 'Create a Microsoft Entra enterprise application',
            body: 'Choose SAML, require assignment and assign the people who need access.',
          },
          {
            title: 'Add the connection',
            body: 'Enter a name, tenant GUID and public HTTPS origin. Copy the identifier and reply URL shown here into Basic SAML Configuration in Entra ID.',
          },
          {
            title: 'Pin the public certificate',
            body: 'Select Sign SAML response and assertion and SHA-256. Paste Certificate (Base64) into Gantry. Replace it when you rotate signing certificates.',
          },
          {
            title: 'Send group object IDs from Entra',
            body: 'For group mappings, open Attributes & Claims → Add a group claim in Entra and send group object IDs. If you select Groups assigned to the application, only direct members receive the group. Gantry refuses sign-in when Entra sends a group overage link. Filter the groups and try again.',
          },
          {
            title: 'Review access',
            body: 'Map the same IDs to roles and clearance. Without matching groups, sign-in resets access to the user role and lowest clearance. Reduced access revokes earlier sessions and API keys. Enable account creation for new users if needed. Trust all sign-ins as MFA only if Conditional Access requires it for everyone.',
          },
          {
            title: 'Save the connection and review retired accounts',
            body: 'Verify the user object ID in the correct tenant. Choose the existing account and enabled connection and select Link account. Obtain approval when required. Accounts that got a password instead are in the list too. Linking ends that password, their passkeys and codes. Link them before you let accounts be created at the first sign-in, or they get a second one. Disable leavers in Gantry too. Entra alone does not end existing Gantry sessions or API keys. New users must wait until every active retired account has been reviewed.',
          },
          {
            title: 'Save and test in a private window or separate browser profile',
            body: 'Keep a local administrator signed in for recovery. Start from Gantry and verify the roles and clearance. For failures, check auth.saml.start, auth.saml.callback and auth.saml.login in the audit log.',
          },
        ],
      },
      {
        id: 'api',
        heading: 'API',
        paragraphs: ['An API key needs the `E` permission of an administrator for these.'],
        bullets: [
          '`GET /api/v4/user/list`, `GET`, `POST`, `DELETE /api/v4/user/{username}`: accounts. With `create_only: true`, an existing account is not changed (`409`).',
          '`DELETE /api/v4/user/{username}/mfa`: reset the second factor',
          '`DELETE /api/v4/user/{username}/sign-on`: end the link to Entra ID',
          '`GET /api/v4/auth/sso/providers`, `PUT`, `DELETE /api/v4/auth/sso/providers/{id}`: providers',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Changes
  // ---------------------------------------------------------------------------
  {
    slug: 'console-changes',
    group: 'Console reference',
    title: 'Changes',
    summary: 'Changes to the rules that a second administrator has to approve. For administrators.',
    primaryAction: { label: 'Open Changes', to: '/changes' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'With `GANTRY_TWO_ADMINISTRATORS`, a second administrator approves each change to policies, accounts, single sign-on, and other rules before Gantry makes it. The changes that wait for that are on this page. The menu has it under **System**, with the number of changes that wait for you.',
        ],
      },
      {
        id: 'ask',
        heading: 'Ask for a change',
        paragraphs: [
          'Make the change where you always make it, and save it. Gantry brings you to this page. Nothing has changed yet.',
          'If Gantry can send mail (`GANTRY_NOTIFY_SMTP_ADDR`), the other administrators get one. Otherwise tell them yourself. **Take back** drops the change. If you save the same thing again, the newer change replaces the older one.',
        ],
      },
      {
        id: 'decide',
        heading: 'Decide about a change',
        paragraphs: [
          'Under **For you to decide** is what others asked for, with every setting that would be different. Passwords and keys are not shown, only that there is a new one. **Approve** makes the change at once, and **Refuse** drops it. You cannot refuse what is about your own account.',
          'If somebody gives an account a password, they can sign in with it until the person has changed it. Think of that before you approve a new administrator.',
          'You cannot approve your own changes. If somebody changed the same thing in the meantime, a change that waits is not made: look at it as it is now, and ask again.',
          'Changes wait for up to 7 days, and are lost if Gantry restarts.',
        ],
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/change`: the changes that wait',
          '`POST /api/v4/change/{id}` with `{"approve": true}` or `{"approve": false}`, for a signed-in browser and not for API keys',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Account and API keys
  // ---------------------------------------------------------------------------
  {
    slug: 'console-account',
    group: 'Console reference',
    title: 'Account',
    summary:
      'Your own profile, theme, password, two-factor authentication, and API keys.',
    primaryAction: { label: 'Open Account', to: '/account' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'See your profile, choose a light or dark theme, change your password, set up two-factor authentication, and make API keys. Open it from the menu under your name, at the top right.',
          '**Profile** shows your username, name, clearance, and role: `Administrator`, `Approver`, `Auditor`, or `Analyst` for somebody who has none of these. Only an administrator can change them, on Users.',
          '**Theme** is kept in this browser, and does not follow you to another one.',
        ],
      },
      {
        id: 'change-password',
        heading: 'Change password',
        paragraphs: [
          'People who use single sign-on change their password at their identity provider. With `--no-auth`, the form is off, and says "Gantry runs without sign-in".',
        ],
        callout: {
          tone: 'warn',
          title: 'What else happens',
          body: 'You stay signed in here. You are signed out on your other devices, all of your API keys are deleted, your share links stop working, and workflows that you made are turned off.',
        },
        steps: [
          {
            title: 'Enter your Current password, a New password, and the New password again',
            body: 'The rule for passwords is below the fields: at least 8 characters, or, with `GANTRY_ISM_PASSWORD_POLICY=true`, at least 14, or 10 with three of upper case, lower case, digits, and symbols.',
          },
          { title: 'Click Change password, and confirm', body: '' },
        ],
      },
      {
        id: 'passkeys',
        heading: 'Passkeys and security keys',
        paragraphs: [
          'After your password, sign in with your fingerprint, your face, or a security key. False pages cannot ask for it, unlike for a code. An account with a passkey takes no codes from an app any more, only recovery codes.',
          'With the first one, you are signed out everywhere else, and your API keys end. Add a second one on another device: if you lose the only one, an administrator has to help you.',
          'If there is no **Add**, the page says why: passkeys work only at the address that the server is set up for (`GANTRY_PUBLIC_URL`).',
        ],
        steps: [
          {
            title: 'Click Add, give it a Name, and enter Your password',
            body: 'If you use codes from an app, enter one. If this server needs passkeys (`GANTRY_REQUIRE_PASSKEY`) and you did not sign in with one, it also needs a **Code from an administrator**, who makes it under Users.',
          },
          { title: 'Click Continue, and use your device when the browser asks', body: '' },
        ],
      },
      {
        id: 'two-factor-authentication',
        heading: 'Codes from an app',
        paragraphs: [
          'After your password, Gantry asks for a code from an app on your phone.',
          'Turning it on signs you out on your other devices and deletes your API keys.',
          'If you leave before the last step, it says "Enter a code from the app to finish". Enter a code, or click **Set up again** for a new key, or **Cancel** to stop.',
          '**Turn off** needs your password and a code from the app or a recovery code. If you lost both, an administrator can reset it on Users.',
        ],
        callout: {
          tone: 'info',
          title: 'Single sign-on',
          body: '**If you use single sign-on**, your identity provider asks for the second factor, and there is nothing to set up here. The page says whether the provider confirmed it at this sign-in. That matters only where the server needs a second factor (`GANTRY_REQUIRE_MFA`).',
        },
        steps: [
          { title: 'Click Set up, enter Your password, and click Continue', body: '' },
          {
            title: 'Add the key to your authenticator app',
            body: 'Scan the QR code with the app, or enter the key next to it.',
          },
          {
            title: 'Click Copy all and keep the 8 recovery codes',
            body: 'Each works once if you lose the app, and Gantry shows them only now.',
          },
          { title: 'Enter a code from the app, and click Turn on', body: '' },
        ],
      },
      {
        id: 'api-keys',
        heading: 'API keys',
        paragraphs: [
          'For scripts and other programs. They send the key as `Authorization: Bearer <key>`, or as `X-User: <username>` and `X-Apikey: <key>`.',
          'A key acts as you, with your clearance. A key with only **Write** cannot list submissions.',
          '**Revoke** asks first. Whatever uses the key stops working at once.',
        ],
        steps: [
          { title: 'Enter a Name that is not in the table yet', body: '' },
          { title: 'Under What the key may do, tick what it needs', body: '' },
          { title: 'Click Make a key', body: '' },
          { title: 'Copy the key and click Done', body: 'It is shown only once; Gantry keeps only a hash of it.' },
        ],
        table: {
          headers: ['Permission', 'API', 'What it allows'],
          rows: [
            { cells: ['**Read**', '`R`', 'Look things up. Enough for an agent that only searches.'] },
            { cells: ['**Write**', '`W`', 'Submit files, and change alerts and transfers that are open to you'] },
            {
              cells: [
                '**Full access**',
                '`E`',
                'Everything that you can do, including administration, and the other two. Only administrators see it.',
              ],
            },
          ],
        },
      },
      {
        id: 'messages',
        heading: 'Messages',
        table: {
          headers: ['Message', 'Meaning'],
          rows: [
            {
              cells: [
                '`Current password is incorrect`, `Invalid current password`',
                'Try again. After several attempts you have to wait.',
              ],
            },
            { cells: ['`The password must have at least …`, `Many people have this password …`', 'The new password is too short, or easy to guess'] },
            {
              cells: [
                '`Invalid TOTP verification code`',
                'Wait for the next code. Check that the clock of the phone is right.',
              ],
            },
            { cells: ['`TOTP code has already been used; …`', 'Each code works once. Wait for the next one.'] },
            { cells: ['`API key name must be at most 128 bytes without control characters`', 'Choose another name'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'API',
        bullets: [
          '`GET /api/v4/user/whoami`: the profile',
          '`GET`, `POST /api/v4/user/{username}`: the names and permissions of keys, and a new password (`current_password`, `password`)',
          '`GET /api/v4/auth/mfa/status`, `POST /api/v4/auth/mfa/enroll`, `/verify`, `/disable`: two-factor authentication, for a signed-in browser and not for API keys',
          '`POST /api/v4/auth/apikey`, `DELETE /api/v4/auth/apikey/{name}`: make and revoke a key. A name in use gives `409`.',
        ],
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Knowledge Centre
  // ---------------------------------------------------------------------------
  {
    slug: 'console-knowledge-centre',
    group: 'Console reference',
    title: 'Knowledge Centre',
    summary:
      'How this built-in documentation works: where to open it, the sidebar, search, links into the console, code copying and page navigation.',
    primaryAction: { label: 'Open Knowledge Centre', to: '/docs' },
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The Knowledge Centre is bundled with the console and works without a session. Open it from the sign-in page (Documentation) or the top bar (Docs). On small screens, it is in the side list too. It makes no API calls apart from the session check every page load makes.',
          'All content is static and changes only when the console is rebuilt.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Top bar: Toggle documentation menu (small screens), the logo with Gantry / Docs linked to `/docs`, the search field (placeholder `Search docs (CDR, MDE, quarantine, ICAP, TOTP…)`, with a Clear search button once you type), the theme toggle, and a button to `/` labelled Open console when signed in or Sign in when not.',
          'Left sidebar: pages listed by group (Start here, How-to guides, Administration & integrations, Console reference, Reference). The current page is highlighted. On small screens it is a drawer, closed with Close menu (X), the backdrop, or by choosing a page.',
          'Reading column: group name, title, an optional primary action button, a summary, then sections. A section can hold paragraphs, a diagram, a callout (normal or warning), bullets, numbered steps with an optional link and code block, a table with an optional Action column of links, and a code block.',
          'Previous / Next links with the neighbouring page titles at the bottom, followed by a one-line note: Gantry is open source · Apache-2.0 (opens Open source & licensing) · GitHub (opens the repository in a new tab).',
          'Links to external sites, such as the GitHub repository and the full Markdown references, open in a new browser tab. All other links stay in the app.',
          'On this page: links to each section, shown on extra-large screens only.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls reference',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            {
              cells: [
                'Sidebar page links',
                'First page (`overview`)',
                'Opens `/docs/<slug>`, scrolls to the top and closes the mobile drawer.',
              ],
            },
            {
              cells: [
                'Unknown slug in the URL',
                '—',
                'Shows the first page (What is Gantry?) and keeps the unknown slug in the URL. No error is shown.',
              ],
            },
            {
              cells: [
                'Search field',
                'Empty; needs at least 2 characters',
                'Searches every page in the browser, ignoring case: titles, summaries, section headings, paragraphs, bullets, steps, table headers and cells, callouts and code. Shows up to 12 hits with the page title, `· <section heading>` and a snippet. Page-title matches are listed first, then summary and heading matches, then body matches.',
              ],
            },
            {
              cells: [
                'Search hit',
                '—',
                'Opens the page, clears the search, then scrolls smoothly to the section.',
              ],
            },
            { cells: ['Clear search', '—', 'Empties the field.'] },
            { cells: ['Theme toggle', '—', 'Same setting as the console toggle.'] },
            { cells: ['Open console / Sign in', '—', 'Goes to `/`, which shows the console or the sign-in page.'] },
            {
              cells: [
                'Primary action, step, table and diagram links',
                '—',
                'Open console routes. When signed out they go through the sign-in page; `/admin/users` also goes through the administrator guard.',
              ],
            },
            {
              cells: [
                'Copy (code blocks)',
                '—',
                'Copies the block and shows Copied for 1.6 s. Clipboard errors are ignored (for example on plain-HTTP pages where the browser blocks clipboard access).',
              ],
            },
            { cells: ['Previous / Next', 'Hidden at the ends', 'Open the neighbouring page.'] },
            { cells: ['On this page links', '—', 'Jump to a section.'] },
          ],
        },
      },
      {
        id: 'flow-find',
        heading: 'Flow: find a topic',
        steps: [
          { title: 'Type in the search field', body: 'Enter at least two characters, for example `TOTP`.' },
          {
            title: 'Click a hit',
            body: 'The page opens and scrolls to the matching section. If nothing matches, no dropdown appears.',
          },
        ],
      },
      {
        id: 'flow-follow',
        heading: 'Flow: follow a guide into the console',
        steps: [
          { title: 'Open a guide', body: 'For example Scan & investigate a suspicious file.' },
          {
            title: 'Click a step link or the primary action',
            body: 'Signed in: the console page opens. Signed out: the sign-in page appears, and the target page loads after you sign in.',
          },
        ],
      },
      {
        id: 'flow-copy',
        heading: 'Flow: copy a command',
        steps: [
          {
            title: 'Click Copy on a code block',
            body: 'The label changes to Copied for 1.6 s. If the clipboard is blocked nothing happens; select the text by hand.',
          },
        ],
      },
      {
        id: 'flow-before-sign-in',
        heading: 'Flow: read the docs before signing in',
        steps: [
          { title: 'Click Documentation', body: 'The link is at the bottom of the sign-in page.' },
          { title: 'Return to sign in', body: 'Click Sign in in the top bar.' },
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', 'None (static content).'] },
            { cells: ['Empty search', 'No dropdown.'] },
            { cells: ['Error', 'None. Unknown slugs show the first page.'] },
            { cells: ['Permission denied', 'Not applicable (public).'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        paragraphs: [
          'None. The page uses only the session state already loaded by `GET /api/v4/user/whoami/` to choose between Open console and Sign in.',
        ],
      },
    ],
  },
];
