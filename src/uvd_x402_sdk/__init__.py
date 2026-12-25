"""
uvd-x402-sdk: Python SDK for x402 payments via Ultravioleta DAO facilitator.

This SDK enables developers to easily integrate x402 cryptocurrency payments
into their Python applications with support for 31 blockchain networks across
8 network types (EVM, SVM, NEAR, Stellar, Algorand, Sui, XRPL, Hedera).

The SDK automatically handles facilitator configuration - users don't need to
configure fee payer addresses or other facilitator details manually.

Supports both x402 v1 and v2 protocols:
- v1: network as string ("base", "solana")
- v2: network as CAIP-2 ("eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp")

New features:
- ERC-8004 Trustless Agents: Submit reputation feedback with proof of payment
- Escrow & Refund: Hold payments in escrow with dispute resolution

Example usage:
    from uvd_x402_sdk import X402Client, require_payment

    # Create a client
    client = X402Client(
        recipient_address="0xYourWallet...",
        facilitator_url="https://facilitator.ultravioletadao.xyz"
    )

    # Verify and settle a payment
    result = client.process_payment(
        x_payment_header=request.headers.get("X-PAYMENT"),
        expected_amount_usd=Decimal("10.00")
    )

    # Or use the decorator
    @require_payment(amount_usd=Decimal("1.00"))
    def protected_endpoint():
        return {"message": "Payment verified!"}

Supported Networks (31 total):
- EVM (19): Base, Ethereum, Polygon, Arbitrum, Optimism, Avalanche, Celo,
            HyperEVM, Unichain, Monad, Scroll, SKALE Base, SKALE Base Sepolia,
            Robinhood, Robinhood Testnet, Arc, Arc Testnet, HashKey, HashKey Testnet
- SVM (2): Solana, Fogo
- NEAR (1): NEAR Protocol
- Stellar (1): Stellar
- Algorand (2): Algorand mainnet, Algorand testnet
- Sui (2): Sui mainnet, Sui testnet
- XRPL (2): XRP Ledger mainnet, XRP Ledger testnet (native XRP)
"""

def _resolve_version() -> str:
    """Read the version from installed package metadata.

    Hardcoding it here meant it drifted from ``pyproject.toml`` whenever a
    release bumped only one of the two: 0.39.0 and 0.40.0 both shipped with
    ``__version__`` still reading "0.38.0". That is not cosmetic - anything
    gating a feature on the version (``__version__ >= "0.40.0"`` to decide
    whether ``score`` is supported) silently gets the wrong answer.

    Reading the metadata means the two cannot disagree again. The fallback
    only applies to a source checkout that was never installed.
    """
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("uvd-x402-sdk")
    except PackageNotFoundError:
        return "0.0.0.dev0"


__version__ = _resolve_version()
__author__ = "Ultravioleta DAO"

from uvd_x402_sdk.receipts import (
    FacilitatorReceipt, PurchaseContext, FetchReceiptResult,
    verify_receipt, payment_response_headers, get_receipt, fetch_with_receipt,
    parse_receipt, validate_purchase_context,
)

from uvd_x402_sdk.bearer import (
    BearerError,
    BearerIssuer,
    BearerPrincipal,
    BearerVerifier,
    protected_resource_metadata,
    protected_resource_metadata_url,
)

from uvd_x402_sdk.client import (
    IDEMPOTENCY_KEY_HEADER,
    IDEMPOTENT_REPLAYED_HEADER,
    PAYMENT_REJECTED,
    PAYMENT_TRANSIENT,
    PAYMENT_UNCONFIRMED,
    PaymentFailureVerdict,
    X402Client,
    admitted_authorization_code,
    derive_idempotency_key,
    is_spent_nonce_error,
    is_transient_error,
    new_idempotency_key,
    payment_conflict_response,
    payment_failure_verdict,
    spent_nonce_evidence,
    transient_503_response,
)
from uvd_x402_sdk.config import (
    X402Config,
    NetworkConfig,
    MultiPaymentConfig,
    FACILITATOR_FALLBACK_KEY,
)
from uvd_x402_sdk.stack_key import (
    DEFAULT_STACK_KEY_HOSTS,
    STACK_KEY_ENV,
    STACK_KEY_HEADER,
    stack_key_allowed,
    usable_stack_key,
)
from uvd_x402_sdk.bindings import (
    Binding,
    BindingStore,
    DynamoDBBindingStore,
    InMemoryBindingStore,
    PostgresBindingStore,
    binding_window_seconds,
    payment_key,
    process_payment_bound,
    purchase_resource,
)
from uvd_x402_sdk.decorators import require_payment, x402_required, configure_x402
from uvd_x402_sdk.exceptions import (
    ADMITTED_AUTHORIZATION_CODES,
    AUTHORIZATION_ALREADY_SETTLED,
    AUTHORIZATION_IN_FLIGHT,
    PAYMENT_ALREADY_USED,
    PAYMENT_PRESENTED_BEFORE,
    PAYMENT_STORE_UNAVAILABLE,
    RECEIPT_REQUEST_CONFLICT,
    X402Error,
    PaymentBindingError,
    PaymentRequiredError,
    PaymentVerificationError,
    PaymentSettlementError,
    UnsupportedNetworkError,
    InvalidPayloadError,
    PaymentExceedsMaxError,
    NoAcceptablePaymentError,
    PolicyRefusedError,
    FacilitatorError,
    StackKeyRedirectError,
    LookupInconclusiveError,
    RegistrationPendingError,
    ConfigurationError,
    TimeoutError as X402TimeoutError,
)
from uvd_x402_sdk.bounded_json import (
    MAX_CHALLENGE_BYTES,
    MAX_JSON_DEPTH,
    JSONBoundsError,
    json_depth_within,
    loads_bounded,
)
from uvd_x402_sdk.policy import (
    OFFER_VALIDITY_EXTENSION,
    REFUSAL_CODES,
    AdvertisedQuote,
    Offer,
    ParsedAccepts,
    PolicyApproval,
    PolicyRefusal,
    PurchasePolicy,
    QuoteComparison,
    TokenAsset,
    UnreadableOffer,
    canonical_address,
    canonical_recipient,
    no_readable_offer,
    offer_valid_until,
    parse_accepts,
)
from uvd_x402_sdk.models import (
    # Payload models
    PaymentPayload,
    EVMPayloadContent,
    SVMPayloadContent,
    SolanaPayloadContent,  # Alias for backward compatibility
    SettlementAccountPayload,  # Crossmint custodial wallets
    NEARPayloadContent,
    StellarPayloadContent,
    SuiPayloadContent,
    XRPLPayloadContent,
    # Requirements models (v1)
    PaymentRequirements,
    # Requirements models (v2)
    PaymentOption,
    PaymentRequirementsV2,
    # Request/Response models
    VerifyRequest,
    VerifyResponse,
    SettleRequest,
    SettleResponse,
    PaymentResult,
)
from uvd_x402_sdk.networks import (
    SUPPORTED_NETWORKS,
    get_network,
    get_network_by_chain_id,
    register_network,
    list_networks,
    get_supported_chain_ids,
    get_supported_network_names,
    NetworkType,
    # Token types (multi-stablecoin support)
    TokenType,
    TokenConfig,
    ALL_TOKEN_TYPES,
    get_token_config,
    get_supported_tokens,
    is_token_supported,
    get_networks_by_token,
    # CAIP-2 utilities (v2 support)
    parse_caip2_network,
    to_caip2_network,
    is_caip2_format,
    normalize_network,
)
from uvd_x402_sdk.response import (
    # v1 response helpers
    create_402_response,
    create_402_headers,
    payment_required_response,
    Payment402Builder,
    # v2 response helpers
    create_402_response_v2,
    create_402_headers_v2,
    payment_required_response_v2,
    Payment402BuilderV2,
    bazaar_extension,
    with_discoverable,
)
from uvd_x402_sdk.facilitator import (
    # Facilitator URL and constants
    DEFAULT_FACILITATOR_URL,
    get_facilitator_url,
    # Fee payer addresses by chain
    ALGORAND_FEE_PAYER_MAINNET,
    ALGORAND_FEE_PAYER_TESTNET,
    SOLANA_FEE_PAYER_MAINNET,
    SOLANA_FEE_PAYER_DEVNET,
    FOGO_FEE_PAYER_MAINNET,
    FOGO_FEE_PAYER_TESTNET,
    NEAR_FEE_PAYER_MAINNET,
    NEAR_FEE_PAYER_TESTNET,
    STELLAR_FEE_PAYER_MAINNET,
    STELLAR_FEE_PAYER_TESTNET,
    SUI_FEE_PAYER_MAINNET,
    SUI_FEE_PAYER_TESTNET,
    XRPL_FEE_PAYER_MAINNET,
    XRPL_FEE_PAYER_TESTNET,
    # EVM facilitator addresses (for reference)
    EVM_FACILITATOR_MAINNET,
    EVM_FACILITATOR_TESTNET,
    # Helper functions
    get_fee_payer,
    get_facilitator_address,
    requires_fee_payer,
    get_all_fee_payers,
    build_payment_info,
)

# ERC-8004 Trustless Agents support
from uvd_x402_sdk.erc8004 import (
    UVD_FEEDBACK_ROLES,
    UVD_PRODUCTS,
    build_uvd_feedback_params,
    Erc8004Client,
    ERC8004_EXTENSION_ID,
    ERC8004_CONTRACTS,
    AgentId,
    ProofOfPayment,
    AgentIdentity,
    AgentRegistrationFile,
    ReputationSummary,
    AtomStats,
    FeedbackEntry,
    FeedbackParams,
    FeedbackRequest,
    FeedbackResponse,
    PrepareRelayFeedbackResponse,
    PrepareSolanaFeedbackResponse,
    RelayAuthorizationParams,
    RELAYED_FEEDBACK_NETWORKS,
    supports_relayed_feedback,
    SOLANA_FEEDBACK_NETWORKS,
    supports_solana_feedback,
    ReputationResponse,
    SettleResponseWithProof,
    MetadataEntryParam,
    RegisterAgentResponse,
    RegisterJobResponse,
    RegisterJobStatus,
    IdentityByOwnerResponse,
    IdentityMetadataResponse,
    IdentityTotalSupplyResponse,
    build_erc8004_payment_requirements,
)

# Escrow & Refund support
from uvd_x402_sdk.escrow import (
    EscrowClient,
    EscrowPayment,
    EscrowStatus,
    RefundRequest,
    RefundStatus,
    Dispute,
    DisputeOutcome,
    ReleaseConditions,
    RefundResponse,
    EscrowListResponse,
    can_release_escrow,
    can_refund_escrow,
    is_escrow_expired,
    escrow_time_remaining,
)

# Bazaar Discovery
from uvd_x402_sdk.discovery import (
    BazaarClient,
    DiscoveryCuration,
    DiscoveryHealth,
    DiscoveryPagination,
    DiscoveryResource,
    DiscoveryResponse,
    HEALTH_FILTERS,
    MAX_SEARCH_LEN,
    METHOD_FILTERS,
    TIER_FILTERS,
    RegistrationKind,
    RegistrationOutcome,
    classify_registration,
)

# Live traffic stream (GET /events, SSE)
from uvd_x402_sdk.events import (
    EVENT_KINDS,
    TrafficEvent,
    TrafficEventStream,
)

# x402 v2 request envelopes (/verify, /settle)
from uvd_x402_sdk.envelope_v2 import (
    AcceptedRequirementsV2,
    ResourceInfoV2,
    build_settle_request_v2,
    build_verify_request_v2,
)

# Envelope SELECTION — which of the two the client sends, and the v1 -> v2
# conversion it needs to send the second one.
from uvd_x402_sdk.envelope import (
    build_settle_request_for_version,
    build_verify_request_for_version,
    resolve_envelope_version,
    to_accepted_requirements_v2,
    to_resource_info_v2,
)

# Wallet Adapters
from uvd_x402_sdk.wallet import (
    WalletAdapter,
    EnvKeyAdapter,
    OWSWalletAdapter,
    EIP3009Params,
    EIP3009Authorization,
    SignedTypedData,
)

# ERC-8128 Signed HTTP Requests (RFC 9421) — wallet-signed API auth.
# The submodule carries the rest (pure core, conformance vectors, presets):
#   from uvd_x402_sdk.erc8128 import build_signature_base, run_conformance, ...
from uvd_x402_sdk.erc8128 import (
    ERC8128_ERROR_RETRYABLE,
    ERC8128_ERROR_STATUS,
    POLICY_PRESETS,
    Erc8128Error,
    NoncePolicy,
    NonceStore,
    VerifiableRequest,
    VerifyPolicy,
    VerifyResult,
    fetch_nonce,
    fetch_nonce_sync,
    policy_from_preset,
    run_conformance,
    sign_request,
    verify_request,
)

# Escrow pre-auth builder (ADR-002 sign-on-assignment) — X-Payment-Auth header
from uvd_x402_sdk.dx402 import (
    EVIDENCE_HEADER,
    AnchoredEvidence,
    ContentHashMismatch,
    DX402Error,
    EvidenceSkipped,
    content_hash,
    dereference_pointer,
    evidence_from_headers,
    parse_evidence_header,
    payer_key_from_ed25519_pubkey,
    payer_key_from_evm_signature,
    payer_key_from_solana_address,
    payment_challenge_from,
    payment_id,
    recover_evidence,
    seal_evidence,
    sealed_roles,
    # The seller half. Missing here, `anchor_evidence` was reachable only as
    # `from uvd_x402_sdk.dx402 import ...` -- so the one call that exists
    # precisely so nobody hand-builds a digest was the one you had to know about
    # to find. Same for the helpers under it.
    ANCHOR_MAX_REQUEST_BYTES,
    anchor_digest,
    anchor_evidence,
    available_backends,
    evidence_header,
    seal_evidence_to,
    sign_anchor_ed25519,
    sign_anchor_evm,
)
from uvd_x402_sdk.money_safety import SAFE_TO_FALLBACK, is_fallback_safe
from uvd_x402_sdk.erc7702 import (
    DelegationResolver,
    delegate_target,
    is_delegated,
    rpc_delegation_resolver,
    sign_eip3009_for_delegated,
    wrap_signature,
)
from uvd_x402_sdk.escrow_signing import (
    ESCROW_PAYMENT_INFO_TYPEHASH,
    RECEIVE_WITH_AUTHORIZATION_TYPES,
    VERIFIED_USDC_DOMAINS,
    LIFECYCLE_ACTIONS,
    LIFECYCLE_DEFAULT_DEADLINE_SECS,
    LIFECYCLE_DOMAIN_NAME,
    LIFECYCLE_DOMAIN_VERSION,
    LIFECYCLE_MAX_DEADLINE_SECS,
    LIFECYCLE_ORDER_TYPES,
    LIFECYCLE_PRIMARY_TYPE,
    build_escrow_pre_auth,
    build_lifecycle_auth,
    build_lifecycle_typed_data,
    canonical_salt,
    compute_escrow_nonce,
    lifecycle_auth_from_signature,
)

# Solana rater-authored ERC-8004 feedback: the signing step between
# /feedback/solana/prepare and /feedback/solana/submit. Stdlib only until
# an Ed25519Signer is instantiated, which needs the 'solana' extra.
from uvd_x402_sdk.solana_signing import (
    Ed25519Signer,
    SolanaFeedbackTransaction,
    SolanaSigner,
    decode_solana_transaction,
    sign_solana_feedback_transaction,
)

# Advanced Escrow (PaymentOperator - on-chain escrow)
# Requires: eth_abi, eth_account, web3, httpx
try:
    from uvd_x402_sdk.advanced_escrow import (
        AdvancedEscrowClient,
        PaymentInfo,
        TaskTier,
        AuthorizationResult,
        TransactionResult,
        TIER_TIMINGS,
        BASE_MAINNET_CONTRACTS,
        ESCROW_CONTRACTS,
        ESCROW_CHAIN_NAMES,
        OPERATOR_ABI,
        OPERATOR_ABI_V2,
        OPERATOR_ABI_V3,
        CREATE3_CHAIN_IDS,
        ESCROW_GENERATIONS,
        EscrowNothingToVoidError,
        EscrowStateUnavailableError,
        get_escrow_generation,
        get_operator_abi,
        DEPOSIT_LIMIT_USDC,
        get_escrow_contracts,
        get_supported_escrow_chains,
        is_escrow_supported,
    )
    ADVANCED_ESCROW_AVAILABLE = True
except ImportError:
    ADVANCED_ESCROW_AVAILABLE = False

__all__ = [
    "payment_challenge_from",
    "available_backends",
    "ANCHOR_MAX_REQUEST_BYTES",
    "anchor_digest",
    "anchor_evidence",
    "evidence_header",
    "seal_evidence_to",
    "sign_anchor_ed25519",
    "sign_anchor_evm",
    # DX402 durable-evidence
    "EVIDENCE_HEADER",
    "AnchoredEvidence",
    "ContentHashMismatch",
    "DX402Error",
    "EvidenceSkipped",
    "dereference_pointer",
    "evidence_from_headers",
    "parse_evidence_header",
    "payment_id",
    "recover_evidence",
    # DX402 seller side
    "seal_evidence",
    "content_hash",
    "payer_key_from_solana_address",
    "payer_key_from_ed25519_pubkey",
    "payer_key_from_evm_signature",
    "sealed_roles",
    "bazaar_extension",
    "with_discoverable",
    "SAFE_TO_FALLBACK",
    "is_fallback_safe",
    "DelegationResolver",
    "delegate_target",
    "is_delegated",
    "rpc_delegation_resolver",
    "sign_eip3009_for_delegated",
    "wrap_signature",
    "wrap_signature",
    "sign_eip3009_for_delegated",
    "rpc_delegation_resolver",
    "is_delegated",
    "delegate_target",
    "DelegationResolver",
    # Version
    "__version__",
    # Sign-in: the access tokens of the OAuth issuer, at the server that receives them
    "BearerVerifier",
    "BearerIssuer",
    "BearerPrincipal",
    "BearerError",
    "protected_resource_metadata",
    "protected_resource_metadata_url",
    # Main client
    "X402Client",
    "is_transient_error",
    "is_spent_nonce_error",
    "spent_nonce_evidence",
    "derive_idempotency_key",
    "IDEMPOTENCY_KEY_HEADER",
    "IDEMPOTENT_REPLAYED_HEADER",
    "new_idempotency_key",
    "admitted_authorization_code",
    "payment_conflict_response",
    "transient_503_response",
    "payment_failure_verdict",
    "PaymentFailureVerdict",
    "PAYMENT_REJECTED",
    "PAYMENT_TRANSIENT",
    "PAYMENT_UNCONFIRMED",
    "ADMITTED_AUTHORIZATION_CODES",
    "AUTHORIZATION_ALREADY_SETTLED",
    "AUTHORIZATION_IN_FLIGHT",
    "RECEIPT_REQUEST_CONFLICT",
    # Purchase binding persisted before the facilitator is called (sellers)
    "Binding",
    "BindingStore",
    "InMemoryBindingStore",
    "PostgresBindingStore",
    "DynamoDBBindingStore",
    "binding_window_seconds",
    "payment_key",
    "process_payment_bound",
    "purchase_resource",
    "PaymentBindingError",
    "PAYMENT_STORE_UNAVAILABLE",
    "PAYMENT_ALREADY_USED",
    "PAYMENT_PRESENTED_BEFORE",
    "build_uvd_feedback_params",
    "UVD_FEEDBACK_ROLES",
    "UVD_PRODUCTS",
    # Configuration
    "X402Config",
    "NetworkConfig",
    "MultiPaymentConfig",
    "FACILITATOR_FALLBACK_KEY",
    # An Ultravioleta DAO service's credential at the facilitator (X-UVD-Stack-Key)
    "DEFAULT_STACK_KEY_HOSTS",
    "STACK_KEY_ENV",
    "STACK_KEY_HEADER",
    "stack_key_allowed",
    "usable_stack_key",
    # Decorators
    "require_payment",
    "x402_required",
    "configure_x402",
    # Exceptions
    "X402Error",
    "PaymentRequiredError",
    "PaymentVerificationError",
    "PaymentSettlementError",
    "UnsupportedNetworkError",
    "InvalidPayloadError",
    "PaymentExceedsMaxError",
    "NoAcceptablePaymentError",
    "PolicyRefusedError",
    "FacilitatorError",
    "StackKeyRedirectError",
    "LookupInconclusiveError",
    "RegistrationPendingError",
    "ConfigurationError",
    "X402TimeoutError",
    # Purchase policy (what this buyer is allowed to sign)
    "PurchasePolicy",
    "PolicyApproval",
    "PolicyRefusal",
    "QuoteComparison",
    "AdvertisedQuote",
    "TokenAsset",
    "Offer",
    "UnreadableOffer",
    "ParsedAccepts",
    "parse_accepts",
    "MAX_CHALLENGE_BYTES",
    "MAX_JSON_DEPTH",
    "JSONBoundsError",
    "json_depth_within",
    "loads_bounded",
    "offer_valid_until",
    "no_readable_offer",
    "canonical_address",
    "canonical_recipient",
    "OFFER_VALIDITY_EXTENSION",
    "REFUSAL_CODES",
    # Payload models
    "PaymentPayload",
    "EVMPayloadContent",
    "SVMPayloadContent",
    "SolanaPayloadContent",
    "SettlementAccountPayload",
    "NEARPayloadContent",
    "StellarPayloadContent",
    "SuiPayloadContent",
    "XRPLPayloadContent",
    # Requirements models
    "PaymentRequirements",
    "PaymentOption",
    "PaymentRequirementsV2",
    # Request/Response models
    "VerifyRequest",
    "VerifyResponse",
    "SettleRequest",
    "SettleResponse",
    "PaymentResult",
    # Networks
    "SUPPORTED_NETWORKS",
    "get_network",
    "get_network_by_chain_id",
    "register_network",
    "list_networks",
    "get_supported_chain_ids",
    "get_supported_network_names",
    "NetworkType",
    # Token types (multi-stablecoin support)
    "TokenType",
    "TokenConfig",
    "ALL_TOKEN_TYPES",
    "get_token_config",
    "get_supported_tokens",
    "is_token_supported",
    "get_networks_by_token",
    # CAIP-2 utilities
    "parse_caip2_network",
    "to_caip2_network",
    "is_caip2_format",
    "normalize_network",
    # Response helpers (v1)
    "create_402_response",
    "create_402_headers",
    "payment_required_response",
    "Payment402Builder",
    # Response helpers (v2)
    "create_402_response_v2",
    "create_402_headers_v2",
    "payment_required_response_v2",
    "Payment402BuilderV2",
    # Facilitator constants and helpers
    "DEFAULT_FACILITATOR_URL",
    "get_facilitator_url",
    "ALGORAND_FEE_PAYER_MAINNET",
    "ALGORAND_FEE_PAYER_TESTNET",
    "SOLANA_FEE_PAYER_MAINNET",
    "SOLANA_FEE_PAYER_DEVNET",
    "FOGO_FEE_PAYER_MAINNET",
    "FOGO_FEE_PAYER_TESTNET",
    "NEAR_FEE_PAYER_MAINNET",
    "NEAR_FEE_PAYER_TESTNET",
    "STELLAR_FEE_PAYER_MAINNET",
    "STELLAR_FEE_PAYER_TESTNET",
    "SUI_FEE_PAYER_MAINNET",
    "SUI_FEE_PAYER_TESTNET",
    "XRPL_FEE_PAYER_MAINNET",
    "XRPL_FEE_PAYER_TESTNET",
    "EVM_FACILITATOR_MAINNET",
    "EVM_FACILITATOR_TESTNET",
    "get_fee_payer",
    "get_facilitator_address",
    "requires_fee_payer",
    "get_all_fee_payers",
    "build_payment_info",
    # ERC-8004 Trustless Agents
    "Erc8004Client",
    "ERC8004_EXTENSION_ID",
    "ERC8004_CONTRACTS",
    "AgentId",
    "ProofOfPayment",
    "AgentIdentity",
    "AgentRegistrationFile",
    "ReputationSummary",
    "AtomStats",
    "FeedbackEntry",
    "FeedbackParams",
    "FeedbackRequest",
    "FeedbackResponse",
    "PrepareRelayFeedbackResponse",
    "PrepareSolanaFeedbackResponse",
    "RelayAuthorizationParams",
    "RELAYED_FEEDBACK_NETWORKS",
    "supports_relayed_feedback",
    "SOLANA_FEEDBACK_NETWORKS",
    "supports_solana_feedback",
    "Ed25519Signer",
    "SolanaFeedbackTransaction",
    "SolanaSigner",
    "decode_solana_transaction",
    "sign_solana_feedback_transaction",
    "ReputationResponse",
    "SettleResponseWithProof",
    "build_erc8004_payment_requirements",
    # Escrow & Refund
    "EscrowClient",
    "EscrowPayment",
    "EscrowStatus",
    "RefundRequest",
    "RefundStatus",
    "Dispute",
    "DisputeOutcome",
    "ReleaseConditions",
    "RefundResponse",
    "EscrowListResponse",
    "can_release_escrow",
    "can_refund_escrow",
    "is_escrow_expired",
    "escrow_time_remaining",
    # Bazaar Discovery
    "BazaarClient",
    "DiscoveryCuration",
    "DiscoveryHealth",
    "DiscoveryPagination",
    "DiscoveryResource",
    "DiscoveryResponse",
    "HEALTH_FILTERS",
    "MAX_SEARCH_LEN",
    "METHOD_FILTERS",
    "TIER_FILTERS",
    "RegistrationKind",
    "RegistrationOutcome",
    "classify_registration",
    # Live traffic stream (GET /events, SSE)
    "EVENT_KINDS",
    "TrafficEvent",
    "TrafficEventStream",
    # x402 v2 request envelopes
    "AcceptedRequirementsV2",
    "ResourceInfoV2",
    "build_verify_request_v2",
    "build_settle_request_v2",
    # Envelope selection (v1 vs v2)
    "resolve_envelope_version",
    "build_verify_request_for_version",
    "build_settle_request_for_version",
    "to_resource_info_v2",
    "to_accepted_requirements_v2",
    # Wallet Adapters
    "WalletAdapter",
    "EnvKeyAdapter",
    "OWSWalletAdapter",
    "EIP3009Params",
    "EIP3009Authorization",
    "SignedTypedData",
    # ERC-8128 Signed HTTP Requests (RFC 9421)
    "sign_request",
    "fetch_nonce",
    "fetch_nonce_sync",
    "verify_request",
    "VerifiableRequest",
    "VerifyPolicy",
    "VerifyResult",
    "NoncePolicy",
    "NonceStore",
    "POLICY_PRESETS",
    "policy_from_preset",
    "Erc8128Error",
    "ERC8128_ERROR_STATUS",
    "ERC8128_ERROR_RETRYABLE",
    "run_conformance",
    # Escrow pre-auth builder (ADR-002 sign-on-assignment). The whole stable
    # surface is uvd_x402_sdk.escrow_signing.__all__.
    "build_escrow_pre_auth",
    "compute_escrow_nonce",
    "canonical_salt",
    "ESCROW_PAYMENT_INFO_TYPEHASH",
    "RECEIVE_WITH_AUTHORIZATION_TYPES",
    "VERIFIED_USDC_DOMAINS",
    # Signed escrow lifecycle orders (release / refundInEscrow)
    "build_lifecycle_auth",
    "build_lifecycle_typed_data",
    "lifecycle_auth_from_signature",
    "LIFECYCLE_ACTIONS",
    "LIFECYCLE_DEFAULT_DEADLINE_SECS",
    "LIFECYCLE_DOMAIN_NAME",
    "LIFECYCLE_DOMAIN_VERSION",
    "LIFECYCLE_MAX_DEADLINE_SECS",
    "LIFECYCLE_ORDER_TYPES",
    "LIFECYCLE_PRIMARY_TYPE",
    # Advanced Escrow (PaymentOperator) - available when eth_abi/web3/httpx installed
    "ADVANCED_ESCROW_AVAILABLE",
    "AdvancedEscrowClient",
    "PaymentInfo",
    "TaskTier",
    "AuthorizationResult",
    "TransactionResult",
    "TIER_TIMINGS",
    "BASE_MAINNET_CONTRACTS",
    "ESCROW_CONTRACTS",
    "ESCROW_CHAIN_NAMES",
    "OPERATOR_ABI",
    "OPERATOR_ABI_V2",
    "OPERATOR_ABI_V3",
    "CREATE3_CHAIN_IDS",
    "ESCROW_GENERATIONS",
    "EscrowNothingToVoidError",
    "EscrowStateUnavailableError",
    "get_escrow_generation",
    "get_operator_abi",
    "DEPOSIT_LIMIT_USDC",
    "get_escrow_contracts",
    "get_supported_escrow_chains",
    "is_escrow_supported",
]

# Conditionally remove Advanced Escrow names from __all__ if not available
if not ADVANCED_ESCROW_AVAILABLE:
    _advanced_names = {
        "AdvancedEscrowClient", "PaymentInfo", "TaskTier",
        "AuthorizationResult", "TransactionResult", "TIER_TIMINGS",
        "BASE_MAINNET_CONTRACTS", "ESCROW_CONTRACTS", "ESCROW_CHAIN_NAMES",
        "OPERATOR_ABI", "OPERATOR_ABI_V2", "OPERATOR_ABI_V3", "CREATE3_CHAIN_IDS",
        "ESCROW_GENERATIONS", "EscrowNothingToVoidError",
        "EscrowStateUnavailableError", "get_escrow_generation",
        "get_operator_abi", "DEPOSIT_LIMIT_USDC",
        "get_escrow_contracts", "get_supported_escrow_chains",
        "is_escrow_supported",
    }
    __all__ = [n for n in __all__ if n not in _advanced_names]

from uvd_x402_sdk.hedera import HederaSigner, build_hedera_requirements, build_hedera_request
__all__ += ["HederaSigner", "build_hedera_requirements", "build_hedera_request"]
__all__ += ["FacilitatorReceipt", "PurchaseContext", "FetchReceiptResult",
            "verify_receipt", "payment_response_headers", "get_receipt",
            "fetch_with_receipt", "parse_receipt", "validate_purchase_context"]

# NEAR offline golden-flow helpers; cryptography is imported only when signing.
from uvd_x402_sdk.near_escrow import NearEd25519Signer, NearLocalSigner
from uvd_x402_sdk.near_events import (
    ArrasAuthorizedData, ArrasCapsSetData, ArrasCompactedData, ArrasEvent,
    ArrasEventData, ArrasOperatorData, ArrasPauseData, ArrasPaymentAmountData,
    ArrasReleasedData, ArrasWithdrawnData, parse_arras_events,
)
from uvd_x402_sdk.near_exact import NearExactDelegateOptions, sign_exact_near_delegate
from uvd_x402_sdk.near_nep413 import (
    NEP413_PREFIX, Nep413SignedMessage, nep413_preimage, sign_nep413,
)
# NEP-413 HTTP authentication (keyid near:<account>:<key>): offline signer.
from uvd_x402_sdk.near_http_auth import (  # noqa: E402
    EXECUTION_MARKET_NEP413_RECIPIENT, NEAR_HTTP_AUTH_ALG, NEAR_HTTP_AUTH_LABEL,
    NEAR_HTTP_AUTH_MAX_NONCE_LENGTH, NEAR_HTTP_AUTH_MAX_VALIDITY_SEC, sign_near_http_request,
)
from uvd_x402_sdk.near_storage import (
    NEAR_ARRAS_STORAGE_DEPOSIT, NEAR_USDC_STORAGE_DEPOSIT, NearStorageTransaction,
    build_arras_storage_deposit, build_usdc_storage_deposit,
)

__all__ += [
    "NearEd25519Signer", "NearLocalSigner", "NearExactDelegateOptions",
    "sign_exact_near_delegate", "NEP413_PREFIX", "Nep413SignedMessage",
    "nep413_preimage", "sign_nep413", "EXECUTION_MARKET_NEP413_RECIPIENT",
    "NEAR_HTTP_AUTH_ALG", "NEAR_HTTP_AUTH_LABEL", "NEAR_HTTP_AUTH_MAX_NONCE_LENGTH",
    "NEAR_HTTP_AUTH_MAX_VALIDITY_SEC", "sign_near_http_request", "NearStorageTransaction",
    "NEAR_ARRAS_STORAGE_DEPOSIT", "NEAR_USDC_STORAGE_DEPOSIT",
    "build_arras_storage_deposit", "build_usdc_storage_deposit", "ArrasAuthorizedData",
    "ArrasCapsSetData", "ArrasCompactedData", "ArrasEvent", "ArrasEventData",
    "ArrasOperatorData", "ArrasPauseData", "ArrasPaymentAmountData", "ArrasReleasedData",
    "ArrasWithdrawnData", "parse_arras_events",
]

# Arras registry: offline writes and explicitly requested read-only RPC views.
from uvd_x402_sdk.near_registry import (  # noqa: E402
    NEAR_REGISTRY_CONTRACTS,
    NEAR_REGISTRY_ESCROWS,
    FeedbackOutcome,
    NearRegistryClient,
    NearRegistryTransaction,
    RegistryError,
    RegistryErrorCode,
    build_give_feedback,
    build_registry_register,
    build_registry_update,
    build_revoke_feedback,
    display_text,
    parse_give_feedback_outcome,
    parse_registry_events,
    parse_registry_receipt_events,
    registry_args_json,
    safe_link,
    sign_registry_transaction,
    summarize_feedback,
)

__all__ += [
    "NEAR_REGISTRY_CONTRACTS", "NEAR_REGISTRY_ESCROWS", "FeedbackOutcome",
    "NearRegistryClient", "NearRegistryTransaction", "RegistryError", "RegistryErrorCode",
    "build_give_feedback", "build_registry_register", "build_registry_update",
    "build_revoke_feedback", "parse_registry_receipt_events",
    "display_text", "parse_give_feedback_outcome", "parse_registry_events", "registry_args_json",
    "safe_link", "sign_registry_transaction", "summarize_feedback",
]

# NEAR ERC-8004 deployments are separate from the legacy Arras registry.
from uvd_x402_sdk.near_erc8004 import (  # noqa: E402
    ERC8004_DEPOSIT_CEILINGS,
    MAX_WALLET_DELAY_NS,
    NEAR_ERC8004_CONTRACTS,
    NEAR_ERC8004_ESCROW_VERIFIERS,
    NEAR_ERC8004_ESCROWS,
    Erc8004Config,
    Erc8004Outcome,
    Erc8004PanicCode,
    Erc8004Rejection,
    NearErc8004Client,
    agent_registry,
    build_erc8004_accept_agent_wallet,
    build_erc8004_append_response,
    build_erc8004_call,
    build_erc8004_give_feedback,
    build_erc8004_give_feedback_with_proof,
    build_erc8004_nft_approve,
    build_erc8004_nft_revoke,
    build_erc8004_nft_revoke_all,
    build_erc8004_nft_transfer,
    build_erc8004_nft_transfer_call,
    build_erc8004_register,
    build_erc8004_revoke_feedback,
    build_erc8004_set_agent_uri,
    build_erc8004_set_agent_wallet,
    build_erc8004_set_metadata,
    build_erc8004_unset_agent_wallet,
    build_erc8004_verify_feedback_proof,
    erc8004_args_json,
    near_erc8004_verifier,
    parse_erc8004_config,
    parse_erc8004_events,
    parse_erc8004_outcome,
    parse_erc8004_receipt_events,
    sign_erc8004_transaction,
)

__all__ += [
    "ERC8004_DEPOSIT_CEILINGS",
    "MAX_WALLET_DELAY_NS",
    "NEAR_ERC8004_CONTRACTS",
    "NEAR_ERC8004_ESCROWS",
    "NEAR_ERC8004_ESCROW_VERIFIERS",
    "near_erc8004_verifier",
    "Erc8004Config",
    "Erc8004Outcome",
    "Erc8004PanicCode",
    "Erc8004Rejection",
    "NearErc8004Client",
    "agent_registry",
    "build_erc8004_accept_agent_wallet",
    "build_erc8004_append_response",
    "build_erc8004_call",
    "build_erc8004_give_feedback",
    "build_erc8004_give_feedback_with_proof",
    "build_erc8004_nft_approve",
    "build_erc8004_nft_revoke",
    "build_erc8004_nft_revoke_all",
    "build_erc8004_nft_transfer",
    "build_erc8004_nft_transfer_call",
    "build_erc8004_register",
    "build_erc8004_revoke_feedback",
    "build_erc8004_set_agent_uri",
    "build_erc8004_set_agent_wallet",
    "build_erc8004_set_metadata",
    "build_erc8004_unset_agent_wallet",
    "build_erc8004_verify_feedback_proof",
    "erc8004_args_json",
    "parse_erc8004_config",
    "parse_erc8004_events",
    "parse_erc8004_outcome",
    "parse_erc8004_receipt_events",
    "sign_erc8004_transaction",
]

# Optional OWS import is lazy in the constructor; base installs stay importable.
from uvd_x402_sdk.near_ows import OwsNearSigner
from uvd_x402_sdk.near_storage import sign_storage_transaction
from uvd_x402_sdk.near_transactions import NearTransactionError, send_near_transaction

__all__ += ["OwsNearSigner", "sign_storage_transaction", "NearTransactionError", "send_near_transaction"]
