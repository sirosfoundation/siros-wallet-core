//! The authentication steps: the envelope's trust questions ([`Envelope::questions`]), then the
//! caller's decisions on them and the checks under the bound key ([`Pending::authenticate`]).

use std::borrow::Cow;

use siros_i18n::{Context, Text};
use siros_syntax::AllOf;

use super::{
    BoundEndpoint, EndpointBasis, OriginPolicy, TrustConfig, Unauthenticated, Verifier, VerifierId,
    VerifierSource,
};
#[cfg(feature = "signed")]
use super::{
    ClaimChannel, ClientBinding, ClientClaim, MetadataSource, ObjectRule, PrefixClaim, PrefixFault,
    PrefixName, PrefixRefusal, Unbound, Verifying,
};
#[cfg(feature = "signed")]
use crate::arrival::ReceivedForm;
#[cfg(feature = "signed")]
use crate::detail;
use crate::effects::{
    Action, ActionName, Decision, Entity, EntityId, EntityType, Evaluation, Slots, Verdict,
};
#[cfg(feature = "signed")]
use crate::effects::{Decided, Reply, Undecided};
use crate::envelope::{Channel, Envelope, Signatures, Signer};
use crate::host::CoreHost;
#[cfg(feature = "signed")]
use crate::host::{Host, Platform};
use crate::ids::{ClientId, DnsName, Origin};
#[cfg(feature = "signed")]
use crate::jose::{Signed, TimeError, Validity};
use crate::json::{Member, Node, Object};
#[cfg(feature = "signed")]
use crate::plugins::Build;
use crate::plugins::Registry;
#[cfg(feature = "signed")]
use crate::plugins::registry::HaipAccess;
#[cfg(feature = "signed")]
use crate::plugins::{Fault, caused};
use crate::recourse::{self, ErrorRoute, Rejected};
use crate::request::MetadataError;
use crate::routing::VerifierMetadata;
use crate::uri::{RedirectUri, Redirects, ResponseUri};

/// The audience a Request Object may name: the wallet, discovered statically (§5.8; reading 13).
#[cfg(feature = "signed")]
const SELF_ISSUED: &str = "https://self-issued.me/v2";

/// The Origin's evaluation: its subject and resource types, and the action.
const ORIGIN: EntityType = siros_syntax::checked!(EntityType, "origin");
/// A `redirect_uri` Client Identifier's evaluation: its subject and resource type, as a prefix's
/// claim names a Client Identifier.
const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// A request whose evaluations wait for the caller's decisions: one slot per evaluation, held
/// with what asked it.
#[must_use]
pub struct Pending<'e, H> {
    envelope: &'e Envelope<'e>,
    #[cfg(feature = "signed")]
    rules: &'e [Box<dyn ObjectRule>],
    response_uri: Option<ResponseUri>,
    asked: Asked<'e, H>,
}

/// What a pending request asked: the Origin's evaluation of an unsigned DC API request under
/// `OriginPolicy::Evaluate`, nothing under `Accept`; the `redirect_uri` Client Identifier's
/// evaluation under the same policy; or each signature's claim, the first apart.
enum Asked<'e, H> {
    Origin(&'e Origin<'e>, Slots<Evaluation>),
    Nothing(&'e Origin<'e>),
    Redirect(Redirected<'e>, Option<Slots<Evaluation>>),
    #[cfg(feature = "signed")]
    Claims(Claimed<'e, H>, Vec<Claimed<'e, H>>),
    #[cfg(not(feature = "signed"))]
    #[expect(dead_code, reason = "a build without prefixes reads no claim")]
    Claims(std::convert::Infallible, std::marker::PhantomData<H>),
}

#[cfg(feature = "signed")]
/// A signature's claim: read by its prefix, with the slots of its own evaluations and the
/// accessor of the `Haip` the prefix's registration bounded, or refused by A1 to A5 or A7.
enum Claimed<'e, H> {
    Read {
        client_id: ClientId<'e>,
        prefix: PrefixName,
        metadata: MetadataSource,
        signed: Signed<'e>,
        claim: Box<dyn PrefixClaim + 'e>,
        slots: Slots<Evaluation>,
        haip: HaipAccess<H>,
    },
    Refused(Unauthenticated),
}

#[cfg(feature = "signed")]
impl<'e, H> Claimed<'e, H> {
    fn of(read: Result<Pieces<'e, H>, Unauthenticated>) -> Self {
        match read {
            Ok(Pieces {
                client_id,
                prefix,
                metadata,
                signed,
                claim,
                haip,
            }) => {
                let slots = Slots::of(claim.questions());
                Self::Read {
                    client_id,
                    prefix,
                    metadata,
                    signed,
                    claim,
                    slots,
                    haip,
                }
            }
            Err(cause) => Self::Refused(cause),
        }
    }

    fn questions(&self) -> &[Evaluation] {
        match self {
            Self::Read { slots, .. } => slots.questions(),
            Self::Refused(_) => &[],
        }
    }
}

/// An unsigned request by URI under the `redirect_uri` prefix (§5.9.3): its Client Identifier,
/// and the endpoint its original part names.
struct Redirected<'e> {
    client_id: ClientId<'e>,
    endpoint: ResponseUri,
}

impl<'e> Redirected<'e> {
    /// The request's Client Identifier read under §5.9.3, refused per A2 in a registry that does
    /// not take the prefix, A13 for an original part that is no absolute `https` URI with a host,
    /// and A12 for an endpoint the request names that is not the original part: "the original
    /// Client Identifier part (without the prefix redirect_uri:) is the Verifier's Redirect URI
    /// (or Response URI when Response Mode direct_post is used)". The Verifier may omit both.
    fn of<H: CoreHost>(
        envelope: &Envelope<'e>,
        registry: &Registry<H>,
        client_id: &ClientId<'e>,
    ) -> Result<Self, Unauthenticated> {
        let original = match client_id.prefixed() {
            Some((prefix, original))
                if registry.takes_redirect_uri() && prefix == RedirectUri::NAME.as_str() =>
            {
                original
            }
            _ => {
                return Err(Unauthenticated::UnknownPrefix {
                    client_id: client_id.to_string(),
                });
            }
        };
        let endpoint =
            ResponseUri::parse(original.to_owned()).map_err(Unauthenticated::EndpointScheme)?;
        let parameters = envelope.parameters();
        for name in ["response_uri", "redirect_uri"] {
            if let Some(named) = parameters.json(name)
                && named.as_str() != Some(original)
            {
                return Err(Unauthenticated::RedirectEndpoint {
                    endpoint: named.written_compact(),
                });
            }
        }
        Ok(Self {
            client_id: client_id.clone(),
            endpoint,
        })
    }

    /// The Client Identifier's evaluation: may it act as a credential Verifier at its Response
    /// URI? Its context holds the request's `response_uri` (§15.8.2), with `verifier_info` and
    /// `dcql_query` as read (reading 22), as a prefix's claim holds them.
    fn evaluation(&self, envelope: &Envelope<'_>) -> Evaluation {
        let entity = || Entity {
            kind: CLIENT_ID,
            id: EntityId::from(&self.client_id),
            properties: None,
        };
        let text = |value: &str| Node::String(Cow::Owned(value.to_owned()));
        let parameters = envelope.parameters();
        let members = [
            (Cow::Borrowed("channel"), Some(text("uri"))),
            (
                Cow::Borrowed("response_uri"),
                Some(text(self.endpoint.as_str())),
            ),
            (
                Cow::Borrowed("verifier_info"),
                envelope
                    .verifier_info()
                    .map(|info| info.clone().into_owned()),
            ),
            (
                Cow::Borrowed("dcql_query"),
                parameters
                    .json("dcql_query")
                    .map(|query| query.clone().into_owned()),
            ),
        ];
        Evaluation::Decide {
            subject: entity(),
            action: Action {
                name: VERIFIER,
                properties: None,
            },
            resource: entity(),
            context: Some(Object::distinct(
                members
                    .into_iter()
                    .filter_map(|(name, value)| value.map(|value| Member { name, value }))
                    .collect(),
            )),
        }
    }
}

/// A request whose Verifier the wallet authenticated, with the Verifier's metadata. Only
/// [`Pending::authenticate`] makes one, so a route answers the Verifier the wallet authenticated.
pub struct Authenticated<'e> {
    envelope: &'e Envelope<'e>,
    verifier: Verifier<'e>,
}

impl<'e> Authenticated<'e> {
    /// The envelope.
    #[must_use]
    pub const fn envelope(&self) -> &'e Envelope<'e> {
        self.envelope
    }

    /// The Verifier.
    #[must_use]
    pub const fn verifier(&self) -> &Verifier<'e> {
        &self.verifier
    }

    /// The Verifier's metadata and keys ([`Verifier::metadata`]), or C6's refusal of the
    /// request's `client_metadata`.
    pub(crate) fn metadata(&self) -> Result<VerifierMetadata<'_>, &MetadataError> {
        self.verifier.metadata().map(VerifierMetadata::of)
    }
}

impl<'e> Envelope<'e> {
    /// The questions that authenticate the Verifier: the Origin's evaluation for an unsigned DC
    /// API request, and the Client Identifier's for an unsigned request under the `redirect_uri`
    /// prefix (each as configured); else each signature's prefix claim. Refused per A1 to A3, A5,
    /// A12, A13 and A15, with the route [`Rejected`] describes.
    ///
    /// # Errors
    ///
    /// The A rule the request breaks.
    #[cfg_attr(
        not(feature = "signed"),
        expect(
            unused_variables,
            reason = "the prefixes read the registry and the host"
        )
    )]
    pub fn questions<H: CoreHost>(
        &'e self,
        registry: &'e Registry<H>,
        config: &TrustConfig,
        host: &H,
    ) -> Result<Pending<'e, H>, Box<Rejected<'e>>> {
        let reject = |cause: Unauthenticated, route| Box::new(Rejected::of(cause, route));
        let response_uri = match (self.channel(), self.routing().response_uri()) {
            (Channel::Uri, Some(text)) => Some(
                ResponseUri::parse(text.to_string())
                    .map_err(|e| reject(Unauthenticated::EndpointScheme(e), None))?,
            ),
            _ => None,
        };
        let asked = match (self.signatures(), self.channel()) {
            (Signatures::Unsecured { client_id }, _) => {
                let redirected = Redirected::of(self, registry, client_id)
                    .map_err(|cause| reject(cause, self.route()))?;
                let slots = match config.origins {
                    OriginPolicy::Accept => None,
                    OriginPolicy::Evaluate => Some(Slots::of(vec![redirected.evaluation(self)])),
                };
                Asked::Redirect(redirected, slots)
            }
            (Signatures::Unsigned, Channel::DcApi(origin)) => match config.origins {
                OriginPolicy::Accept => Asked::Nothing(origin),
                OriginPolicy::Evaluate => {
                    Asked::Origin(origin, Slots::of(vec![origin_evaluation(origin)]))
                }
            },
            (Signatures::Unsigned, Channel::Uri)
            | (
                Signatures::One {
                    client_id: None, ..
                },
                _,
            ) => {
                return Err(reject(Unauthenticated::ClientIdAbsent, self.route()));
            }
            #[cfg(not(feature = "signed"))]
            (
                Signatures::One {
                    client_id: Some(client_id),
                    ..
                },
                _,
            ) => return Err(reject(unclaimed(client_id), self.route())),
            #[cfg(not(feature = "signed"))]
            (Signatures::Many(signers), _) => {
                let read = |signer: &Signer<'e>| {
                    signer
                        .client_id()
                        .map_or(Unauthenticated::ClientIdAbsent, unclaimed)
                };
                let reasons = signers
                    .rest()
                    .map(read)
                    .fold(AllOf::one(read(signers.first())), |all, cause| {
                        all.and(AllOf::one(cause))
                    });
                return Err(reject(Unauthenticated::NoSignature(reasons), self.route()));
            }
            #[cfg(feature = "signed")]
            (
                Signatures::One {
                    jws,
                    client_id: Some(client_id),
                },
                _,
            ) => {
                let claimed = self
                    .claim(
                        registry,
                        host,
                        client_id.clone(),
                        jws.signed(),
                        response_uri.as_ref(),
                    )
                    .map_err(|cause| reject(cause, self.route()))?;
                Asked::Claims(Claimed::of(Ok(claimed)), Vec::new())
            }
            #[cfg(feature = "signed")]
            (Signatures::Many(signers), _) => {
                let read = |signer: &Signer<'e>| -> Result<Pieces<'e, H>, Unauthenticated> {
                    let client_id = signer.client_id().ok_or(Unauthenticated::ClientIdAbsent)?;
                    self.claim(
                        registry,
                        host,
                        client_id.clone(),
                        signer.signed(),
                        response_uri.as_ref(),
                    )
                };
                let first = read(signers.first());
                match (first, failures(signers.rest().map(read))) {
                    (Err(first), Ok(causes)) => {
                        let reasons = causes
                            .into_iter()
                            .fold(AllOf::one(first), |all, cause| all.and(AllOf::one(cause)));
                        let cause = Unauthenticated::NoSignature(reasons);
                        return Err(reject(cause, self.route()));
                    }
                    (first, rest) => {
                        let rest: Vec<_> = match rest {
                            Ok(causes) => causes.into_iter().map(Err).collect(),
                            Err(rest) => rest,
                        };
                        Asked::Claims(
                            Claimed::of(first),
                            rest.into_iter().map(Claimed::of).collect(),
                        )
                    }
                }
            }
        };
        Ok(Pending {
            envelope: self,
            #[cfg(feature = "signed")]
            rules: registry.object_rules(),
            response_uri,
            asked,
        })
    }

    /// A signature's claim, read by the prefix its Client Identifier names (§5.9.1): A1 for
    /// `origin`, A15 for `redirect_uri` in a registry that takes it, A2 for an unregistered prefix
    /// or none (a pre-registered client, §5.9.2), A5 for the prefix's rule, A7 for an `alg` the
    /// `Haip` the prefix's registration bounded does not state.
    #[cfg(feature = "signed")]
    fn claim<H: Build>(
        &'e self,
        registry: &'e Registry<H>,
        host: &H,
        client_id: ClientId<'e>,
        signed: Signed<'e>,
        response_uri: Option<&ResponseUri>,
    ) -> Result<Pieces<'e, H>, Unauthenticated> {
        let (prefix, haip) = match client_id.prefixed() {
            Some(("origin", _)) => return Err(Unauthenticated::Origin),
            Some((name, _))
                if registry.takes_redirect_uri() && name == RedirectUri::NAME.as_str() =>
            {
                return Err(Unauthenticated::SignedRedirectUri {
                    client_id: client_id.to_string(),
                });
            }
            Some((name, _)) => registry.client_prefix(name),
            None => None,
        }
        .ok_or_else(|| Unauthenticated::UnknownPrefix {
            client_id: client_id.to_string(),
        })?;
        let channel = match self.received().form() {
            ReceivedForm::DcApi { origin, .. } => ClaimChannel::DcApi(origin),
            ReceivedForm::Uri { uri, .. } => ClaimChannel::Uri {
                request_uri: uri.request_uri(),
                response_uri: response_uri.cloned(),
            },
            // A registry that takes the prefix refused the claim above (A15), and `Envelope::parse`
            // reads this form as `Signatures::Unsecured`: an envelope another registry read
            // reaches here, and that registry supports no `redirect_uri` prefix.
            ReceivedForm::UnsignedUri { .. } => {
                return Err(Unauthenticated::UnknownPrefix {
                    client_id: client_id.to_string(),
                });
            }
        };
        let read = ClientClaim {
            client_id: client_id.clone(),
            signed,
            parameters: self.parameters(),
            channel,
            verifier_info: self.verifier_info(),
            query: self.parameters().json("dcql_query"),
        };
        let claim = prefix.claim(read, host).map_err(|rule| {
            Unauthenticated::Prefix(PrefixRefusal {
                prefix: prefix.name(),
                rule,
            })
        })?;
        let alg = signed.header().alg();
        if !haip(host).verifies().accepts(alg) {
            return Err(Unauthenticated::Algorithm {
                alg: alg.as_str().to_owned(),
            });
        }
        Ok(Pieces {
            client_id,
            prefix: prefix.name(),
            metadata: prefix.metadata(),
            signed,
            claim,
            haip,
        })
    }

    /// The route of an error before authentication: the DC API's, or by URI the `response_uri`
    /// the payload names, unverified.
    fn route(&self) -> Option<ErrorRoute<'e>> {
        match self.channel() {
            Channel::DcApi(_) => Some(recourse::dc_api_route()),
            Channel::Uri => recourse::unverified(self.parameters()),
        }
    }
}

#[cfg(feature = "signed")]
/// A signature's claim before its slots are counted.
struct Pieces<'e, H> {
    client_id: ClientId<'e>,
    prefix: PrefixName,
    metadata: MetadataSource,
    signed: Signed<'e>,
    claim: Box<dyn PrefixClaim + 'e>,
    haip: HaipAccess<H>,
}

/// A signature's Client Identifier in a build without Client Identifier Prefixes (feature
/// `signed`): A1 for `origin`, else A2, as for a prefix the build does not register.
#[cfg(not(feature = "signed"))]
fn unclaimed(client_id: &ClientId<'_>) -> Unauthenticated {
    match client_id.prefixed() {
        Some(("origin", _)) => Unauthenticated::Origin,
        _ => Unauthenticated::UnknownPrefix {
            client_id: client_id.to_string(),
        },
    }
}

/// The Origin's evaluation: may the Origin act as a credential Verifier over the DC API?
fn origin_evaluation(origin: &Origin<'_>) -> Evaluation {
    let entity = || Entity {
        kind: ORIGIN,
        id: EntityId::from(origin),
        properties: None,
    };
    Evaluation::Decide {
        subject: entity(),
        action: Action {
            name: VERIFIER,
            properties: None,
        },
        resource: entity(),
        context: Some(Object::single(
            Cow::Borrowed("channel"),
            Node::String(Cow::Borrowed("dc_api")),
        )),
    }
}

impl<'e, H: CoreHost> Pending<'e, H> {
    /// The evaluations for the caller, in order: the Origin's, or each claim's in the
    /// signatures' order.
    pub fn questions(&self) -> impl Iterator<Item = &Evaluation> {
        #[cfg(feature = "signed")]
        let (origin, first, rest): (&[Evaluation], &[Evaluation], &[Claimed<'e, H>]) =
            match &self.asked {
                Asked::Origin(_, slots) | Asked::Redirect(_, Some(slots)) => {
                    (slots.questions(), &[], &[])
                }
                Asked::Nothing(_) | Asked::Redirect(_, None) => (&[], &[], &[]),
                Asked::Claims(first, rest) => (&[], first.questions(), rest),
            };
        #[cfg(feature = "signed")]
        return origin
            .iter()
            .chain(first)
            .chain(rest.iter().flat_map(Claimed::questions));
        #[cfg(not(feature = "signed"))]
        match &self.asked {
            Asked::Origin(_, slots) | Asked::Redirect(_, Some(slots)) => slots.questions().iter(),
            Asked::Nothing(_) | Asked::Redirect(_, None) => [].iter(),
            Asked::Claims(never, _) => match *never {},
        }
    }

    /// The authenticated request. `decide` answers every evaluation of `questions`, once, in
    /// order, and each claim reads the decisions on its own evaluations. Then the first claim, in
    /// the signatures' order, whose binding holds (A6), whose endpoint holds by URI (A12: no
    #[cfg_attr(
        feature = "signed",
        doc = "`response_uri`, or [`PrefixClaim::endpoint`] refusing it), whose signature verifies under"
    )]
    #[cfg_attr(
        not(feature = "signed"),
        doc = "`response_uri`, or `PrefixClaim::endpoint` refusing it), whose signature verifies under"
    )]
    /// the bound key (A8), with the Request Object inside its validity (A9) and its `aud` absent
    /// or `https://self-issued.me/v2` (A10). A11 lists each signature's reason when none does. A
    /// refusal carries the route [`Rejected`] describes. The bound claim words the framework's
    /// name for the Verifier through `context`.
    ///
    /// # Errors
    ///
    /// The A rule the request breaks, or a fault of the wallet: `context` words no text of a
    /// binding.
    #[cfg_attr(
        not(feature = "signed"),
        expect(
            unused_variables,
            reason = "the claims read the configuration, the context and the host"
        )
    )]
    pub fn authenticate(
        self,
        decide: impl FnMut(&Evaluation) -> Decision,
        config: &TrustConfig,
        context: &Context,
        host: &H,
    ) -> Result<Authenticated<'e>, Box<Rejected<'e>>> {
        let Self {
            envelope,
            #[cfg(feature = "signed")]
            rules,
            response_uri,
            asked,
        } = self;
        let authenticated = |id, named: Named<'e>, endpoint| Authenticated {
            envelope,
            verifier: Verifier {
                id,
                #[cfg(feature = "signed")]
                key: named.key,
                name: named.name,
                facts: named.facts,
                host: named.host,
                metadata: named.metadata,
                redirects: named.redirects,
                endpoint,
            },
        };
        match asked {
            Asked::Nothing(origin) => Ok(authenticated(
                VerifierId::Origin(origin),
                Named::request(envelope),
                BoundEndpoint::DcApi,
            )),
            Asked::Redirect(redirected, slots) => {
                let Redirected {
                    client_id,
                    endpoint,
                } = redirected;
                let permitted = slots.is_none_or(|slots| {
                    slots
                        .fill(decide)
                        .replies()
                        .iter()
                        .all(|reply| reply.answer().verdict == Verdict::Permit)
                });
                if !permitted {
                    let cause = Unauthenticated::Untrusted {
                        client_id: client_id.to_string(),
                    };
                    return Err(Box::new(Rejected::of(cause, envelope.route())));
                }
                Ok(authenticated(
                    VerifierId::RedirectUri(client_id),
                    Named::request(envelope),
                    BoundEndpoint::ResponseUri {
                        uri: endpoint,
                        basis: EndpointBasis::Request,
                    },
                ))
            }
            Asked::Origin(origin, slots) => {
                let filled = slots.fill(decide);
                if filled
                    .replies()
                    .iter()
                    .all(|reply| reply.answer().verdict == Verdict::Permit)
                {
                    Ok(authenticated(
                        VerifierId::Origin(origin),
                        Named::request(envelope),
                        BoundEndpoint::DcApi,
                    ))
                } else {
                    let cause = Unauthenticated::Untrusted {
                        client_id: origin.to_string(),
                    };
                    Err(Box::new(Rejected::of(cause, envelope.route())))
                }
            }
            #[cfg(not(feature = "signed"))]
            Asked::Claims(never, _) => match never {},
            #[cfg(feature = "signed")]
            Asked::Claims(first, rest) => {
                let check = Check {
                    envelope,
                    rules,
                    response_uri: response_uri.as_ref(),
                    config,
                    context,
                    now: host.get::<dyn Platform>().now(),
                };
                let mut decide = decide;
                let mut checked = |claimed: Claimed<'e, H>| match claimed {
                    Claimed::Refused(cause) => Err(Failed::rule(cause, envelope.route())),
                    Claimed::Read {
                        client_id,
                        prefix,
                        metadata,
                        signed,
                        claim,
                        slots,
                        haip,
                    } => {
                        let filled = slots.fill(&mut decide);
                        check
                            .claim(
                                &client_id,
                                (prefix, metadata),
                                claim.as_ref(),
                                &signed,
                                filled.replies(),
                                haip(host),
                            )
                            .map(|(named, endpoint)| {
                                authenticated(
                                    VerifierId::Client { client_id, prefix },
                                    named,
                                    endpoint,
                                )
                            })
                    }
                };
                let (cause, route) = match checked(first).map_err(|failed| *failed) {
                    Ok(authenticated) => return Ok(authenticated),
                    Err(Failed::Rule { cause, route }) => (cause, route),
                    Err(Failed::Fault(fault)) => return Err(Box::new(Rejected::of(fault, None))),
                };
                let Signatures::Many(_) = envelope.signatures() else {
                    return Err(Box::new(Rejected::of(cause, route)));
                };
                let mut reasons = AllOf::one(cause);
                for claimed in rest {
                    match checked(claimed).map_err(|failed| *failed) {
                        Ok(authenticated) => return Ok(authenticated),
                        Err(Failed::Rule { cause, .. }) => {
                            reasons = reasons.and(AllOf::one(cause));
                        }
                        Err(Failed::Fault(fault)) => {
                            return Err(Box::new(Rejected::of(fault, None)));
                        }
                    }
                }
                let cause = Unauthenticated::NoSignature(reasons);
                Err(Box::new(Rejected::of(cause, envelope.route())))
            }
        }
    }
}

/// How the framework names the Verifier, what it states, the host its prefix authenticated,
/// where its key came from, where its metadata comes from, and the Redirect URIs it lists.
struct Named<'e> {
    #[cfg(feature = "signed")]
    key: Option<super::KeySource>,
    name: Option<Text>,
    facts: Option<Object<'static>>,
    host: Option<DnsName<'static>>,
    metadata: VerifierSource<'e>,
    redirects: Redirects,
}

impl<'e> Named<'e> {
    /// An Origin's Verifier: nothing named, the request's `client_metadata`.
    fn request(envelope: &'e Envelope<'e>) -> Self {
        Self {
            #[cfg(feature = "signed")]
            key: None,
            name: None,
            facts: None,
            host: None,
            metadata: VerifierSource::Request(envelope.client_metadata()),
            redirects: Redirects::UNLISTED,
        }
    }
}

#[cfg(feature = "signed")]
/// Each error of `results` when every result failed, else every result.
fn failures<T, E>(
    mut results: impl Iterator<Item = Result<T, E>>,
) -> Result<Vec<E>, Vec<Result<T, E>>> {
    let mut causes = Vec::new();
    while let Some(result) = results.next() {
        match result {
            Err(cause) => causes.push(cause),
            Ok(found) => {
                return Err(causes
                    .into_iter()
                    .map(Err)
                    .chain([Ok(found)])
                    .chain(results)
                    .collect());
            }
        }
    }
    Ok(causes)
}

#[cfg(feature = "signed")]
/// Why a claim does not authenticate the Verifier: an A rule it breaks, with the route its error
/// takes, or a fault of the wallet, which ends the authentication.
enum Failed<'e> {
    /// The A rule.
    Rule {
        cause: Unauthenticated,
        route: Option<ErrorRoute<'e>>,
    },
    /// The fault, which the End-User alone hears of.
    Fault(Fault),
}

#[cfg(feature = "signed")]
impl<'e> Failed<'e> {
    fn rule(cause: Unauthenticated, route: Option<ErrorRoute<'e>>) -> Box<Self> {
        Box::new(Self::Rule { cause, route })
    }
}

#[cfg(feature = "signed")]
/// What checking a claim reads: the envelope, the decisions, the `response_uri` as parsed, the
/// configuration, the context that words the binding and the platform's clock.
struct Check<'c, 'e> {
    envelope: &'e Envelope<'e>,
    rules: &'e [Box<dyn ObjectRule>],
    response_uri: Option<&'c ResponseUri>,
    config: &'c TrustConfig,
    context: &'c Context<'c>,
    now: crate::host::Timestamp,
}

#[cfg(feature = "signed")]
impl<'e> Check<'_, 'e> {
    /// A claim's decisions and binding (A6), endpoint (A12), signature (A8), validity (A9) and
    /// audience (A10), each refusal with its route. The binding's metadata keeps the prefix's
    /// declaration, else the wallet faults.
    fn claim(
        &self,
        client_id: &ClientId<'_>,
        (prefix, declared): (PrefixName, MetadataSource),
        claim: &dyn PrefixClaim,
        signed: &Signed<'_>,
        replies: &[Reply<Evaluation>],
        haip: &dyn crate::host::Haip,
    ) -> Result<(Named<'e>, BoundEndpoint), Box<Failed<'e>>> {
        let unverified = || self.envelope.route();
        let decided = Decided::of(replies).map_err(|undecided| match undecided {
            Undecided::Denied => Failed::rule(
                Unauthenticated::Untrusted {
                    client_id: client_id.to_string(),
                },
                unverified(),
            ),
            Undecided::Unasked => Box::new(Failed::Fault(caused(
                detail!("{client_id}: questions", client_id = client_id.to_string()),
                PrefixFault::Undecided,
            ))),
        })?;
        let binding = claim
            .bind(
                decided,
                self.now,
                self.config.skew,
                self.context,
                Verifying::of(haip),
            )
            .map_err(|unbound| self.unbound(client_id, prefix, unbound, unverified()))?;
        let ClientBinding {
            key,
            name,
            facts,
            host,
            metadata,
            redirect_uris,
        } = binding;
        let redirects = redirect_uris.map_or(Redirects::UNLISTED, Redirects::listed);
        let metadata = match (declared, metadata) {
            (MetadataSource::Framework, Some(metadata)) => {
                VerifierSource::Framework(metadata.into_metadata())
            }
            (MetadataSource::Request, None) => {
                VerifierSource::Request(self.envelope.client_metadata())
            }
            (MetadataSource::Framework, None) => {
                let fault = Unbound::Fault(PrefixFault::Unresolved);
                return Err(self.unbound(client_id, prefix, fault, unverified()));
            }
            (MetadataSource::Request, Some(_)) => {
                let fault = Unbound::Fault(PrefixFault::Unsolicited);
                return Err(self.unbound(client_id, prefix, fault, unverified()));
            }
        };
        let endpoint = match self.envelope.channel() {
            Channel::DcApi(_) => BoundEndpoint::DcApi,
            Channel::Uri => {
                let uri = self.response_uri.ok_or_else(|| {
                    Failed::rule(
                        Unauthenticated::Endpoint { response_uri: None },
                        unverified(),
                    )
                })?;
                let basis = claim
                    .endpoint(decided, uri)
                    .map_err(|unbound| self.unbound(client_id, prefix, unbound, unverified()))?;
                BoundEndpoint::ResponseUri {
                    uri: uri.clone(),
                    basis,
                }
            }
        };
        let route = match &endpoint {
            BoundEndpoint::ResponseUri {
                uri,
                basis: EndpointBasis::Framework,
            } => {
                let route = recourse::listed(uri.clone(), self.envelope.routing().echo().cloned());
                #[cfg(feature = "uri")]
                let route = route.redirecting(redirects.clone());
                Some(route)
            }
            BoundEndpoint::ResponseUri {
                basis: EndpointBasis::Request,
                ..
            }
            | BoundEndpoint::DcApi => unverified(),
        };
        let failed = |cause| Failed::rule(cause, route.clone());
        haip.verify(key.key(), signed)
            .map_err(|_| failed(Unauthenticated::Signature))?;
        self.validity()
            .map_err(|cause| failed(Unauthenticated::Validity(cause)))?;
        self.audience()
            .map_err(|aud| failed(Unauthenticated::Audience { aud }))?;
        if let Some(refusal) = self
            .rules
            .iter()
            .find_map(|rule| rule.check(self.envelope.parameters().object()))
        {
            return Err(failed(Unauthenticated::Object(refusal)));
        }
        let named = Named {
            key: Some(key.source().clone()),
            name,
            facts,
            host,
            metadata,
            redirects,
        };
        Ok((named, endpoint))
    }

    /// A6 for a decision that binds nothing or names the Verifier with a text the wallet cannot
    /// show, with the prefix's rule when the decisions break it, and A12 for an endpoint the
    /// decision omits, on `route`; the wallet's fault for a binding its context does not word, and
    /// for a prefix that breaks the core's contract.
    fn unbound(
        &self,
        client_id: &ClientId<'_>,
        prefix: PrefixName,
        unbound: Unbound,
        route: Option<ErrorRoute<'e>>,
    ) -> Box<Failed<'e>> {
        match unbound {
            Unbound::Denied => Failed::rule(
                Unauthenticated::Untrusted {
                    client_id: client_id.to_string(),
                },
                route,
            ),
            Unbound::Rule(rule) => Failed::rule(
                Unauthenticated::Binding(PrefixRefusal { prefix, rule }),
                route,
            ),
            Unbound::Endpoint => Failed::rule(
                Unauthenticated::Endpoint {
                    response_uri: self.response_uri.map(|uri| uri.as_str().to_owned()),
                },
                route,
            ),
            Unbound::Name(cause) => Failed::rule(
                Unauthenticated::Name {
                    client_id: client_id.to_string(),
                    cause,
                },
                route,
            ),
            fault @ (Unbound::Unworded(_) | Unbound::Fault(_)) => Box::new(Failed::Fault(caused(
                detail!("{client_id}: binding", client_id = client_id.to_string()),
                fault,
            ))),
        }
    }

    /// A9: the Request Object is processed before `exp` and at or after `nbf`, each within the
    /// skew, when present (RFC 7519 §4.1.4, §4.1.5).
    fn validity(&self) -> Result<(), TimeError> {
        let parameters = self.envelope.parameters();
        Validity::read(parameters.json("exp"), parameters.json("nbf"))?
            .check(self.now, self.config.skew)
    }

    /// A10: `aud` absent or `https://self-issued.me/v2` (§5.8).
    fn audience(&self) -> Result<(), String> {
        match self.envelope.parameters().json("aud") {
            None => Ok(()),
            Some(Node::String(aud)) if aud == SELF_ISSUED => Ok(()),
            Some(other) => Err(other.written_compact()),
        }
    }
}
