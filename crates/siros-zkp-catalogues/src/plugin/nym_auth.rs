//! nym_auth's implementation of the wallet catalogue contract.
use super::{
    query, CardText, CatalogueError, ParsedQuery, ProofHost, Registered, WalletCatalogue, ZkpReq,
};
use crate::capability::Capability;
use crate::catalogue::{form_of, AGE_CHECK, MDOC_DOCTYPE, PSEUDONYM};
use crate::system::NymAuthSystem;
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::host::{AnsweredContext, AnsweredQuery};
use siros_openid4vp::plugins::FormatQuery;
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::routing::QueryContext;
use siros_syntax::AllOf;
use siros_zkp_req::{CredentialType, SystemId, ZkpReqQuery};

/// nym_auth with only the systems the host has installed.
#[derive(Debug, Clone)]
pub struct NymAuth(Vec<NymAuthSystem>);

impl NymAuth {
    /// Use exactly these systems. Selection still follows the verifier's order.
    #[must_use]
    pub fn new(systems: &[NymAuthSystem]) -> Self {
        Self(systems.to_vec())
    }
}

impl<H: ProofHost> ZkpReq<H> {
    /// Install exactly the built-in proof systems named by the host.
    ///
    /// # Errors
    /// An empty list, an unknown identifier or a repeated system.
    pub fn from_system_ids(ids: &[String]) -> Result<Self, CatalogueError> {
        let systems = ids
            .iter()
            .map(|name| {
                let id = SystemId::new(name);
                NymAuthSystem::from_id(&id).ok_or(CatalogueError::Unknown(id))
            })
            .collect::<Result<_, _>>()?;
        Self::from_catalogue(NymAuth(systems))
    }
}

impl Default for NymAuth {
    fn default() -> Self {
        Self::new(&NymAuthSystem::STABLE)
    }
}

impl<H: ProofHost> WalletCatalogue<H> for NymAuth {
    fn capabilities(&self) -> Vec<Capability> {
        self.0.iter().copied().map(Capability::from).collect()
    }

    fn claims(&self, query: &ZkpReqQuery) -> bool {
        // A dedicated nym_auth credential always uses this catalogue. Other
        // mdocs may also carry independent catalogues (nym_auth 0.7, Layouts).
        match query.credential_type() {
            CredentialType::MsoMdoc { doctype } => {
                *doctype == MDOC_DOCTYPE
                    || query
                        .items()
                        .iter()
                        .any(|item| matches!(item.fn_id().as_str(), PSEUDONYM | AGE_CHECK))
            }
            kind => !matches!(form_of(kind), Ok(None)),
        }
    }

    fn query<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: QueryContext<'q>,
    ) -> Result<Box<dyn FormatQuery + 'q>, AllOf<Refusal>> {
        Ok(Box::new(query::read(input, &context, &self.0)?))
    }

    fn answer<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<H> + 'q>, AllOf<Refusal>> {
        let form = input.verifier_id_form;
        let read = query::read(input, context.context(), &self.0)?;
        Ok(Box::new(read.answering(&context, form)?))
    }

    fn register_mdoc(&self, mdoc: &StoredMdoc) -> Option<Registered> {
        Registered::from_mdoc(mdoc)
    }

    fn needs_seed(&self) -> bool {
        true
    }

    fn statements(&self) -> Vec<Box<dyn siros_i18n::Message>> {
        CardText::FIXED
            .into_iter()
            .map(|text| Box::new(text) as Box<dyn siros_i18n::Message>)
            .collect()
    }
}
