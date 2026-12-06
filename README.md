# PhishLens

PhishLens is an offline phishing analysis application. The analysis core uses
local heuristics only: it does not send content to a service, resolve or open
URLs, download files, or save analysis history.

Risk scores are heuristic indicators, not proof that a message is malicious or
safe. Every score point is the sum of points attached to findings shown in the
result. The current bands are LOW below 3 points, MEDIUM from 3 through 6, and
HIGH at 7 or more. These point weights and thresholds are rule-based choices,
not calibrated probabilities. Email phrase checks do not understand quotation,
negation, sarcasm, or surrounding context, so quoted warnings and legitimate
messages can still receive findings. Format and coverage notes have zero points
and do not raise phishing risk. Bare hostnames are checked with a format note
when no scheme was supplied.

## Analysis input limits

- Email text: 100,000 characters.
- Individual URL: 2,048 characters.
- Extracted URLs per email: at most 100.

Oversized direct inputs are rejected with an input-limit error. URL-like strings
inside email are analyzed locally and never opened.

## Desktop application

Install the project and its test tools with `python -m pip install -e ".[test]"`,
then start the application with `python -m phishlens` or `phishlens`. The GUI is
built with the Python standard library's Tkinter and ttk widgets.

History is optional and off unless the user selects **Save this input and its
findings on this device** for an analysis. Saved entries include the input text
and findings, and are kept unencrypted in the operating system's local
application-data folder. They may be included in device backups. Entries can be
removed from the application's history individually or cleared from the History
screen; this does not guarantee secure erasure from database files, journals,
or backups.

The app never opens or fetches URLs, downloads files, or sends analyzed content
to an external service.

## Development

Install the test extra with `python -m pip install -e ".[test]"`, then run
`python -m pytest`.
