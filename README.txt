# Falaq Food — Authentication Backend Starter

This is the first backend foundation for the Falaq Food dashboard.

## Included
- Cloudflare Pages Function API (`functions/api/[[path]].js`)
- D1 database schema (`schema.sql`)
- Cloudflare Pages/D1 config template (`wrangler.toml`)

## Important
The existing `index.html` is not yet wired to these endpoints. Do not deploy this as a completed login system until the frontend integration is added and tested.

## Cloudflare setup
1. Create a D1 database named `falaq-food-db`.
2. Open D1 > Console and run all SQL from `schema.sql`.
3. In the Pages project, add a D1 binding:
   - Variable name: `DB`
   - Select database: `falaq-food-db`
4. Add a secret environment variable named `SETUP_SECRET` with a long random value. Keep it private.
5. Deploy the Pages project with the `functions` folder included.
6. After frontend integration, use the one-time setup endpoint to create the first admin:
   `POST /api/auth/setup`
   JSON body: `{"setupSecret":"YOUR_SETUP_SECRET","username":"admin","displayName":"Main Admin","password":"A-long-unique-password-12+"}`
7. The setup endpoint only works while the users table is empty. After admin creation, remove the `SETUP_SECRET` environment variable and redeploy.

## API routes
- `POST /api/auth/setup` — one-time initial admin bootstrap
- `POST /api/auth/login` — login, sets secure HttpOnly session cookie
- `GET /api/auth/me` — current user
- `POST /api/auth/logout` — logout
- `GET /api/users` — admin-only user list
- `POST /api/users` — admin-only create viewer
- `PATCH /api/users/:id` — admin-only activate/deactivate or reset password
- `GET /api/data` — authenticated read access for all users
- `PUT /api/data` — admin-only data save
- `GET /api/custom-lists` — authenticated read access
- `PUT /api/custom-lists` — admin-only update

Passwords are PBKDF2-SHA256 hashed; sessions are stored as SHA-256 token hashes in D1.
