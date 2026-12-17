DROP TRIGGER IF EXISTS update_categories_updated_at ON categories;
DROP INDEX IF EXISTS idx_categories_user_type_name_unique;
DROP INDEX IF EXISTS idx_categories_user_id;
DROP TABLE IF EXISTS categories;
