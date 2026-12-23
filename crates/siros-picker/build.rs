// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Compile the wallet's PaSO amount rule and ISO 4217 table outside the Android sandbox.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "android")]
    {
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR")?);
        let schemas = siros_syntax::Schemas::new()
            .source(siros_syntax::ISO)?
            .source(include_str!("../siros-paso/src/paso.schemas"))?;
        let amount = schemas
            .number("paso_currency_amount")
            .and_then(|i| schemas.bytes(i))
            .ok_or("missing PaSO amount schema")?;
        std::fs::write(out.join("amount"), amount.1)?;
        std::fs::write(out.join("tables"), schemas.tables().bytes())?;
    }
    Ok(())
}
