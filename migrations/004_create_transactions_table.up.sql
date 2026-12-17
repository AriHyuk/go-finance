CREATE TABLE transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    wallet_id UUID NOT NULL REFERENCES wallets(id) ON DELETE RESTRICT,
    target_wallet_id UUID NULL REFERENCES wallets(id) ON DELETE RESTRICT,
    category_id UUID NULL REFERENCES categories(id) ON DELETE RESTRICT,
    type VARCHAR(10) NOT NULL CHECK (type IN ('income', 'expense', 'transfer')),
    amount BIGINT NOT NULL CHECK (amount > 0),
    description VARCHAR(255) NOT NULL DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_transactions_shape CHECK (
        (type = 'transfer' AND target_wallet_id IS NOT NULL AND target_wallet_id <> wallet_id AND category_id IS NULL)
        OR
        (type IN ('income', 'expense') AND target_wallet_id IS NULL AND category_id IS NOT NULL)
    )
);

CREATE INDEX idx_transactions_user_occurred ON transactions(user_id, occurred_at DESC, created_at DESC);
CREATE INDEX idx_transactions_wallet_id ON transactions(wallet_id);
CREATE INDEX idx_transactions_target_wallet_id ON transactions(target_wallet_id) WHERE target_wallet_id IS NOT NULL;
CREATE INDEX idx_transactions_category_id ON transactions(category_id) WHERE category_id IS NOT NULL;

CREATE TRIGGER update_transactions_updated_at
    BEFORE UPDATE ON transactions
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

COMMENT ON TABLE transactions IS 'Stores income, expense, and transfer ledger entries with strict wallet/category constraints';
