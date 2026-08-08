// lucide-react (0.264+ / 1.x) dropped the "exports" map that carried the
// TS "types" condition, and only ships a legacy "typings" field, which
// TypeScript's "bundler" moduleResolution does not reliably pick up in all
// setups. No currently published version restores proper exports-based
// type resolution, so we declare the module ambiently here to unblock
// `tsc -b` / `npm run build`. Runtime behavior is unaffected — this only
// widens the type of imports from 'lucide-react' to `any`.
declare module 'lucide-react';
