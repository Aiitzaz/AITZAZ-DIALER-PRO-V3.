-- Extend D1 leads to store the fields used by the existing CRM UI.
ALTER TABLE leads ADD COLUMN email TEXT;
ALTER TABLE leads ADD COLUMN zip TEXT;
ALTER TABLE leads ADD COLUMN campaign TEXT;
ALTER TABLE leads ADD COLUMN owner TEXT;
ALTER TABLE leads ADD COLUMN status TEXT NOT NULL DEFAULT 'New';
ALTER TABLE leads ADD COLUMN consent_label TEXT NOT NULL DEFAULT 'Not verified';
ALTER TABLE leads ADD COLUMN notes TEXT;
