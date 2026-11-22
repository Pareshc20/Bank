# Change watch

**Owner:** the content owner (a role in our company, not a tool).

**Cadence:** check at least monthly, and on any major announcement:
- RBI Master Directions and Notifications pages
- SEBI circulars
- CERT-In
- MeitY
- eGazette

## Process for each change
1. **Identify** the change.
2. **Assess** the affected clauses and controls.
3. **Update the register**: mark old clauses superseded with
   `bccm mark-superseded OLD --by NEW`; add new clauses as `unverified`.
4. **Compliance/legal review**: the compliance lead signs off with `bccm mark-verified`.
5. **Release**: bump `register_date` (`registers/REGISTER.yaml`) and `__version__`,
   and add a `CHANGELOG.md` entry listing the regulatory changes.

Every output shows the module version and register date.
