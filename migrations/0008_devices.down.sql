ALTER TABLE auth_second_step_challenges DROP COLUMN first_factor, DROP COLUMN reason;
DROP TABLE auth_devices;
UPDATE auth_schema SET version = 7;
