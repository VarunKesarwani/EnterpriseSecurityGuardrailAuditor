# Security Auditor interview dashboard

Angular standalone dashboard for the interview demo. It calls the API's `/api/demo/scan`, `/api/demo/ai/explain`, and finding review endpoints. The production Angular build targets the API's `wwwroot` folder so the API can host the compiled app. `npm install` is required before `npm start` or `npm run build`.

The API also currently serves a dependency-free static preview from `wwwroot/index.html`, so the scan/review demo remains usable while package installation is unavailable. The Angular source is the maintained UI implementation.
