-- Private addresses need a permission per connection. Existing connections keep it.
INSERT INTO settings (key, value, encrypted, updated_at)
SELECT 'opnsense.private_target', 'true', 0, updated_at FROM settings WHERE key = 'opnsense.url' AND value <> '';
UPDATE identity_providers SET config = json_set(config, '$.private', json('true')) WHERE json_extract(config, '$.profile') <> 'entra';
DELETE FROM settings WHERE key = 'legacy.imported';
