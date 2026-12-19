/* @ts-self-types="./siros_zkp_req_wasm.d.ts" */

/**
 * The proof job [`ZkpPresenter::job`] returns: opaque to JavaScript, the
 * value [`ZkpProvers::prove`] takes.
 */
export class JsProofJob {
    static __wrap(ptr) {
        const obj = Object.create(JsProofJob.prototype);
        obj.__wbg_ptr = ptr;
        JsProofJobFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        JsProofJobFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_jsproofjob_free(ptr, 0);
    }
}
if (Symbol.dispose) JsProofJob.prototype[Symbol.dispose] = JsProofJob.prototype.free;

/**
 * The proof output [`ZkpProvers::prove_job`] returns: the pseudonym and
 * the ZK proof, the value [`ZkpPresenter::assemble`] consumes. Opaque to
 * JavaScript beyond the accessors.
 */
export class JsProofOutput {
    static __wrap(ptr) {
        const obj = Object.create(JsProofOutput.prototype);
        obj.__wbg_ptr = ptr;
        JsProofOutputFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        JsProofOutputFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_jsproofoutput_free(ptr, 0);
    }
    /**
     * The `pseudonym` as raw bytes (32).
     * @returns {Uint8Array}
     */
    pseudonym() {
        const ret = wasm.jsproofoutput_pseudonym(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * The proof as raw bytes (the `zk_proof` bstr).
     * @returns {Uint8Array}
     */
    zkProof() {
        const ret = wasm.jsproofoutput_zkProof(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
}
if (Symbol.dispose) JsProofOutput.prototype[Symbol.dispose] = JsProofOutput.prototype.free;

/**
 * A system's prover, loaded from its pinned artifact: the value [`ZkpProvers::add`] takes.
 */
export class SystemProver {
    static __wrap(ptr) {
        const obj = Object.create(SystemProver.prototype);
        obj.__wbg_ptr = ptr;
        SystemProverFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        SystemProverFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_systemprover_free(ptr, 0);
    }
    /**
     * The system identifier.
     * @returns {string}
     */
    system() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.systemprover_system(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) SystemProver.prototype[Symbol.dispose] = SystemProver.prototype.free;

/**
 * The presenter chain's prepared state, held for the host between calls: the query's
 * selected pair, the attestation the seed opens, the prepared statement. Opaque to
 * JavaScript.
 *
 * The composition the registry selected (#198): the rulebook entry the `prepare` input's
 * `rulebook` member names — `config nym_auth` (the standard pattern driven by the
 * rulebook's config; the default, what an absent member selects, and the entry the live
 * validation drove as the default at v0.12.0) or `native nym_auth` (the hand-written
 * chain, the example native plugin). The hand-written modules stay in the catalogues —
 * the `native nym_auth` entry, and the oracle the equivalence tests check the
 * config-composed chain against.
 */
export class ZkpPresenter {
    static __wrap(ptr) {
        const obj = Object.create(ZkpPresenter.prototype);
        obj.__wbg_ptr = ptr;
        ZkpPresenterFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        ZkpPresenterFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_zkppresenter_free(ptr, 0);
    }
    /**
     * The assembled presentation (CBOR) — the `vp_token`'s value, from
     * the prover's output. The nym_auth rulebook v0.4's
     * `ZkpPresentation` (nym_auth_rulebook.md, the Presentation
     * section's CDDL): `system_id`, `proof` as the proof system's raw
     * bytes, `issuer_key_set`, `? proof_time`, `results` — the shape
     * the deployed verifier's parser and the native SDK presenters
     * speak (found live in the realeyes demo: the draft-0.1 envelope
     * this crate used to emit carries `proof_backend`, an unknown
     * member the verifier refuses). The prover still produces the
     * draft-0.1 `ProofEnvelope` internally; this boundary promotes its
     * `inputs` to the rulebook's top level. The rest of the draft-0.1
     * lineage on this side (the typed `ZkpPresentation`,
     * `vp_token_json`, the catalogues' verifier-side parser) is the
     * zkp owners' alignment follow-up. Note: `vpTokenJson` decodes the
     * draft-0.1 shape — a host driving THIS assemble builds the
     * `vp_token` JSON itself (the mini-wallet seam does).
     * @param {JsProofOutput} output
     * @returns {Uint8Array}
     */
    assemble(output) {
        _assertClass(output, JsProofOutput);
        const ret = wasm.zkppresenter_assemble(this.__wbg_ptr, output.__wbg_ptr);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * The bytes the device key signs — ES256 over these, host-side (the
     * page's `WscdManagerJs.sign`, or WebCrypto directly); the key never
     * crosses the wasm boundary.
     * @returns {Uint8Array}
     */
    dataToSign() {
        const ret = wasm.zkppresenter_dataToSign(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * The proof job the loaded provers take, from the device signature
     * (raw ES256 bytes, 64).
     *
     * # Errors
     *
     * Throws the crate's refusal shape for a signature the statement
     * refuses.
     * @param {Uint8Array} device_signature
     * @returns {JsProofJob}
     */
    job(device_signature) {
        const ptr0 = passArray8ToWasm0(device_signature, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.zkppresenter_job(this.__wbg_ptr, ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return JsProofJob.__wrap(ret[0]);
    }
    /**
     * The same chain, the same default — the name the validation harness
     * drove live at realeyes through the #198 cutover, and the entry the
     * hosts that name it keep calling. It delegates to
     * [`Self::prepare`]: the two entries are the one path, and both take
     * the same `rulebook` member.
     *
     * # Errors
     *
     * Throws the same refusal shape as [`Self::prepare`].
     * @param {any} input
     * @returns {ZkpPresenter}
     */
    static prepareComposed(input) {
        const ret = wasm.zkppresenter_prepareComposed(input);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ZkpPresenter.__wrap(ret[0]);
    }
    /**
     * Prepares the credential's answer in the request's session: the
     * first query option with a usable pair for `system`, the attestation
     * the `seed` opens, the statement in the session — composed by the
     * rulebook registry (#198) from the entry the input's `rulebook`
     * member names, `config nym_auth` by default: the config-composed
     * chain (the standard pattern over the rulebook's config — the
     * validated default) or the native plugin (the hand-written chain).
     * Both shapes give byte-identical presentations. The next steps:
     * [`Self::data_to_sign`], the host's ES256 signature,
     * [`Self::job`], [`crate::ZkpProvers::prove_job`],
     * [`Self::assemble`].
     *
     * # Errors
     *
     * Throws the crate's refusal shape (`{error_code, kind, code}`): the
     * §5 `access_denied` for data-dependent failures — a seed that does
     * not open `ssc`, an issuer the query's `trusted_authorities` do not
     * admit, no usable pair for the system, a `rulebook` member the
     * registry does not carry — and the host-kind codes for inputs that
     * do not parse.
     * @param {any} input
     * @returns {ZkpPresenter}
     */
    static prepare(input) {
        const ret = wasm.zkppresenter_prepare(input);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return ZkpPresenter.__wrap(ret[0]);
    }
    /**
     * The identifier of the system the statement proves with: the input's `system`, or the one
     * `prepare` selected by the credential's layout (nym_auth 0.7, "Systems"). The host loads
     * this system's prover before [`crate::ZkpProvers::prove_job`].
     * @returns {string}
     */
    system() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.zkppresenter_system(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) ZkpPresenter.prototype[Symbol.dispose] = ZkpPresenter.prototype.free;

/**
 * The provers of the systems whose artifacts the host loaded.
 */
export class ZkpProvers {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        ZkpProversFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_zkpprovers_free(ptr, 0);
    }
    /**
     * Holds `prover` for its system, in place of any prover of that system.
     * @param {SystemProver} prover
     */
    add(prover) {
        _assertClass(prover, SystemProver);
        var ptr0 = prover.__destroy_into_raw();
        wasm.zkpprovers_add(this.__wbg_ptr, ptr0);
    }
    /**
     * Loads nym_auth 0.7's decoy-digest system from `nym_auth_mdoc_v07.lfa2.zst`
     * (`systems/longfellow-nym_auth-0.7.md`, Section 8).
     *
     * # Errors
     *
     * Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
     * pinned artifact, `artifact_decompress`, `artifact_content`, `artifact_archive`,
     * `artifact_table`, or `artifact_refused`.
     * @param {Uint8Array} archive
     */
    loadLongfellowV07(archive) {
        const ptr0 = passArray8ToWasm0(archive, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.zkpprovers_loadLongfellowV07(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Loads `urn:circuits:longfellow:nym_auth:v1` from `circuits.zst`.
     *
     * # Errors
     *
     * Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
     * pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
     * @param {Uint8Array} circuits_zst
     */
    loadLongfellow(circuits_zst) {
        const ptr0 = passArray8ToWasm0(circuits_zst, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.zkpprovers_loadLongfellow(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Loads `urn:circuits:vega:nym_auth:v1` from `shapes.zst`.
     *
     * # Errors
     *
     * Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
     * pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
     * @param {Uint8Array} shapes_zst
     */
    loadVega(shapes_zst) {
        const ptr0 = passArray8ToWasm0(shapes_zst, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.zkpprovers_loadVega(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * No system yet.
     */
    constructor() {
        const ret = wasm.zkpprovers_new();
        this.__wbg_ptr = ret;
        ZkpProversFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * Proves `job` (from [`ZkpPresenter::job`]) with the loaded system:
     * the JS-facing half of the presenter chain, the same proof the
     * `NymAuthProver` impl serves to Rust hosts.
     *
     * # Errors
     *
     * Throws `{kind: "prover"}` with the `ProverFailure`'s code for a job
     * the loaded artifacts cannot prove.
     * @param {JsProofJob} job
     * @returns {JsProofOutput}
     */
    prove(job) {
        _assertClass(job, JsProofJob);
        const ret = wasm.zkpprovers_prove(this.__wbg_ptr, job.__wbg_ptr);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return JsProofOutput.__wrap(ret[0]);
    }
    /**
     * The identifiers of the loaded systems.
     * @returns {string[]}
     */
    systems() {
        const ret = wasm.zkpprovers_systems(this.__wbg_ptr);
        var v1 = getArrayJsValueFromWasm0(ret[0], ret[1]);
        wasm.__wbindgen_free(ret[0], ret[1] * 4, 4);
        return v1;
    }
}
if (Symbol.dispose) ZkpProvers.prototype[Symbol.dispose] = ZkpProvers.prototype.free;

/**
 * Whether a credential can present at the current time (#161): the
 * match's filter, so an expired credential never reaches the consent
 * (the SDK's #451 parity). The same credential half `prepare` runs —
 * the form, the issuer signature, the validity — without a query or a
 * seed. Answers `{usable: true}` or `{usable: false, code}` with the
 * refusal's stable code (`credential`, the failed test's class); an
 * mdoc this crate cannot parse answers `code: "credential_form"` —
 * fail-closed for the mdoc path (the presenter could never prove it),
 * while the SEAM offers what it cannot judge (its rule, not this one).
 * @param {string} credential_b64
 * @returns {any}
 */
export function credentialUsable(credential_b64) {
    const ptr0 = passStringToWasm0(credential_b64, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.credentialUsable(ptr0, len0);
    return ret;
}

/**
 * Obtains a system's circuit artifact and loads its prover. The input is `{system, cache?,
 * url?, mirrors?}`: the cache's copy comes first, then `url`, then each mirror. Pass the
 * answer to [`crate::ZkpProvers::add`].
 *
 * # Errors
 *
 * Throws `{kind: "host"}` with:
 *
 * - `unknown_system`, `mirror_base` or `cache_unavailable` for the input;
 * - the code of `Unobtained` when no source gives the pinned file, with its `detail`;
 * - the loader's code for a pinned file it refuses.
 * @param {any} input
 * @returns {Promise<SystemProver>}
 */
export function obtainProver(input) {
    const ret = wasm.obtainProver(input);
    return ret;
}

/**
 * Whether the delivered `seed` opens the credential's own commitment: the
 * receipt-time check (#186's class) of `attestation::seed_opens`.
 *
 * - A decoy-digest credential: the seed opens `bsc` (nym_auth 0.7,
 *   "Issuance of the seeds").
 * - The v1 items: `SHA-256(seed)` equals the `ssc` row of the rulebook's
 *   declared seed-path (G8, #198; privatedata v0.1 §7).
 *
 * Answers `{commits: true}` or `{commits: false}`, or `null` when the check
 * cannot judge: the credential is no nym_auth attestation, its form breaks a
 * reading rule, or the seed is not 16 bytes. The caller interprets the
 * `null`: the store takes the record as delivered, and the proving step
 * validates the document itself.
 * @param {string} credential_b64
 * @param {Uint8Array} seed
 * @returns {any}
 */
export function seedCommits(credential_b64, seed) {
    const ptr0 = passStringToWasm0(credential_b64, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passArray8ToWasm0(seed, wasm.__wbindgen_malloc);
    const len1 = WASM_VECTOR_LEN;
    const ret = wasm.seedCommits(ptr0, len0, ptr1, len1);
    return ret;
}

/**
 * The `vp_token` of JSON Response Modes (`zkp_req`, Section 6.1), from `[{query_id,
 * presentations}]`.
 *
 * # Errors
 *
 * Throws `{kind: "host"}` for bytes that are no presentation.
 * @param {any} entries
 * @returns {string}
 */
export function vpTokenJson(entries) {
    let deferred2_0;
    let deferred2_1;
    try {
        const ret = wasm.vpTokenJson(entries);
        var ptr1 = ret[0];
        var len1 = ret[1];
        if (ret[3]) {
            ptr1 = 0; len1 = 0;
            throw takeFromExternrefTable0(ret[2]);
        }
        deferred2_0 = ptr1;
        deferred2_1 = len1;
        return getStringFromWasm0(ptr1, len1);
    } finally {
        wasm.__wbindgen_free(deferred2_0, deferred2_1, 1);
    }
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg_Error_30c8987f7c2ed4e2: function(arg0, arg1) {
            const ret = Error(getStringFromWasm0(arg0, arg1));
            return ret;
        },
        __wbg_Number_14af1003b8dd5ead: function(arg0) {
            const ret = Number(arg0);
            return ret;
        },
        __wbg_String_8564e559799eccda: function(arg0, arg1) {
            const ret = String(arg1);
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_boolean_get_5b446f51afd21013: function(arg0) {
            const v = arg0;
            const ret = typeof(v) === 'boolean' ? v : undefined;
            return isLikeNone(ret) ? 0xFFFFFF : ret ? 1 : 0;
        },
        __wbg___wbindgen_debug_string_4687d8d8c2017d52: function(arg0, arg1) {
            const ret = debugString(arg1);
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_in_92f62ee1427d9e49: function(arg0, arg1) {
            const ret = arg0 in arg1;
            return ret;
        },
        __wbg___wbindgen_is_function_1f9d30630b8b1d3d: function(arg0) {
            const ret = typeof(arg0) === 'function';
            return ret;
        },
        __wbg___wbindgen_is_object_3c45d4f2dde4e749: function(arg0) {
            const val = arg0;
            const ret = typeof(val) === 'object' && val !== null;
            return ret;
        },
        __wbg___wbindgen_is_string_90b56bc79aad6f6c: function(arg0) {
            const ret = typeof(arg0) === 'string';
            return ret;
        },
        __wbg___wbindgen_is_undefined_8865fb403f8fe9d8: function(arg0) {
            const ret = arg0 === undefined;
            return ret;
        },
        __wbg___wbindgen_jsval_loose_eq_677f21e468d6b461: function(arg0, arg1) {
            const ret = arg0 == arg1;
            return ret;
        },
        __wbg___wbindgen_number_get_2e0e7dee9f701a71: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'number' ? obj : undefined;
            getDataViewMemory0().setFloat64(arg0 + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, !isLikeNone(ret), true);
        },
        __wbg___wbindgen_string_get_0380ccaa2f57f0d9: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_41e9ee4f547fc59a: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg__wbg_cb_unref_dcc1a90847f04c41: function(arg0) {
            arg0._wbg_cb_unref();
        },
        __wbg_body_4e088733babc630d: function(arg0) {
            const ret = arg0.body;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_call_187d372bd5fdd4aa: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = arg0.call(arg1, arg2);
            return ret;
        }, arguments); },
        __wbg_call_6137034ef55c9d0f: function() { return handleError(function (arg0, arg1) {
            const ret = arg0.call(arg1);
            return ret;
        }, arguments); },
        __wbg_cancel_7c2a08c8db4c73f3: function(arg0) {
            const ret = arg0.cancel();
            return ret;
        },
        __wbg_crypto_38df2bab126b63dc: function(arg0) {
            const ret = arg0.crypto;
            return ret;
        },
        __wbg_delete_b905efa10954af1c: function(arg0, arg1, arg2) {
            const ret = arg0.delete(getStringFromWasm0(arg1, arg2));
            return ret;
        },
        __wbg_done_b41a1d26cdb37fb6: function(arg0) {
            const ret = arg0.done;
            return ret;
        },
        __wbg_fetch_b6afa7121ba7f8c4: function() { return handleError(function (arg0, arg1) {
            const ret = fetch(getStringFromWasm0(arg0, arg1));
            return ret;
        }, arguments); },
        __wbg_getRandomValues_a608c4436c19407a: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_getRandomValues_c44a50d8cfdaebeb: function() { return handleError(function (arg0, arg1) {
            arg0.getRandomValues(arg1);
        }, arguments); },
        __wbg_get_31af05bd4842a84f: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(arg0, arg1);
            return ret;
        }, arguments); },
        __wbg_get_658f6698067d9515: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(arg0, arg1);
            return ret;
        }, arguments); },
        __wbg_get_done_7020b91c987365c7: function(arg0) {
            const ret = arg0.done;
            return isLikeNone(ret) ? 0xFFFFFF : ret ? 1 : 0;
        },
        __wbg_get_unchecked_288889d017702237: function(arg0, arg1) {
            const ret = arg0[arg1 >>> 0];
            return ret;
        },
        __wbg_get_value_87fbd6ad1283f2e7: function(arg0) {
            const ret = arg0.value;
            return ret;
        },
        __wbg_get_with_ref_key_6412cf3094599694: function(arg0, arg1) {
            const ret = arg0[arg1];
            return ret;
        },
        __wbg_instanceof_ArrayBuffer_a99f175873e5d9b8: function(arg0) {
            let result;
            try {
                result = arg0 instanceof ArrayBuffer;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_CacheStorage_b9fc5dfc731980f7: function(arg0) {
            let result;
            try {
                result = arg0 instanceof CacheStorage;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Cache_4309cd934acb7284: function(arg0) {
            let result;
            try {
                result = arg0 instanceof Cache;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Response_b8758567269c30b2: function(arg0) {
            let result;
            try {
                result = arg0 instanceof Response;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Uint8Array_828cef2aaacafc31: function(arg0) {
            let result;
            try {
                result = arg0 instanceof Uint8Array;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_isArray_e15a2ff68ffdbef2: function(arg0) {
            const ret = Array.isArray(arg0);
            return ret;
        },
        __wbg_isSafeInteger_717808ad6a54bd9e: function(arg0) {
            const ret = Number.isSafeInteger(arg0);
            return ret;
        },
        __wbg_iterator_e3c31c892080e444: function() {
            const ret = Symbol.iterator;
            return ret;
        },
        __wbg_length_7f3c00c40364105e: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_length_d4bdea10311bd9cf: function(arg0) {
            const ret = arg0.length;
            return ret;
        },
        __wbg_match_c9682c7274131c0d: function(arg0, arg1, arg2) {
            const ret = arg0.match(getStringFromWasm0(arg1, arg2));
            return ret;
        },
        __wbg_msCrypto_bd5a034af96bcba6: function(arg0) {
            const ret = arg0.msCrypto;
            return ret;
        },
        __wbg_new_16797ab29a2ac227: function() { return handleError(function (arg0) {
            const ret = new ReadableStreamDefaultReader(arg0);
            return ret;
        }, arguments); },
        __wbg_new_1dbf7428bba60a42: function(arg0) {
            const ret = new Uint8Array(arg0);
            return ret;
        },
        __wbg_new_617a8cdb8bb1130e: function() {
            const ret = new Object();
            return ret;
        },
        __wbg_new_from_slice_9a868026ffa4208a: function(arg0, arg1) {
            const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
            return ret;
        },
        __wbg_new_typed_b01cb72a8af741a3: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined_______true_(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return ret;
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_with_length_3da0ad195f6f63ba: function(arg0) {
            const ret = new Uint8Array(arg0 >>> 0);
            return ret;
        },
        __wbg_new_with_opt_buffer_source_e803364cc9dbd879: function() { return handleError(function (arg0) {
            const ret = new Response(arg0);
            return ret;
        }, arguments); },
        __wbg_next_33784799010f1bbe: function(arg0) {
            const ret = arg0.next;
            return ret;
        },
        __wbg_next_f4aac29c42af995c: function() { return handleError(function (arg0) {
            const ret = arg0.next();
            return ret;
        }, arguments); },
        __wbg_node_84ea875411254db1: function(arg0) {
            const ret = arg0.node;
            return ret;
        },
        __wbg_now_aa4ccb83129e9e55: function() {
            const ret = Date.now();
            return ret;
        },
        __wbg_now_e7c6795a7f81e10f: function(arg0) {
            const ret = arg0.now();
            return ret;
        },
        __wbg_ok_125878a7db256ecb: function(arg0) {
            const ret = arg0.ok;
            return ret;
        },
        __wbg_open_c35e93b027257492: function(arg0, arg1, arg2) {
            const ret = arg0.open(getStringFromWasm0(arg1, arg2));
            return ret;
        },
        __wbg_performance_3fcf6e32a7e1ed0a: function(arg0) {
            const ret = arg0.performance;
            return ret;
        },
        __wbg_process_44c7a14e11e9f69e: function(arg0) {
            const ret = arg0.process;
            return ret;
        },
        __wbg_prototypesetcall_bc27214492979395: function(arg0, arg1, arg2) {
            Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), arg2);
        },
        __wbg_put_bbca42771defa466: function(arg0, arg1, arg2, arg3) {
            const ret = arg0.put(getStringFromWasm0(arg1, arg2), arg3);
            return ret;
        },
        __wbg_queueMicrotask_9833f9a49df95a49: function(arg0) {
            const ret = arg0.queueMicrotask;
            return ret;
        },
        __wbg_queueMicrotask_a72f977e97f23c5f: function(arg0) {
            queueMicrotask(arg0);
        },
        __wbg_randomFillSync_6c25eac9869eb53c: function() { return handleError(function (arg0, arg1) {
            arg0.randomFillSync(arg1);
        }, arguments); },
        __wbg_read_2a943774344c9728: function(arg0) {
            const ret = arg0.read();
            return ret;
        },
        __wbg_require_b4edbdcf3e2a1ef0: function() { return handleError(function () {
            const ret = module.require;
            return ret;
        }, arguments); },
        __wbg_resolve_0076e10020304ede: function(arg0) {
            const ret = Promise.resolve(arg0);
            return ret;
        },
        __wbg_set_6be42768c690e380: function(arg0, arg1, arg2) {
            arg0[arg1] = arg2;
        },
        __wbg_static_accessor_GLOBAL_266715b9d96ba635: function() {
            const ret = typeof global === 'undefined' ? null : global;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_GLOBAL_THIS_10fb7dc1ae063179: function() {
            const ret = typeof globalThis === 'undefined' ? null : globalThis;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_SELF_0b583911f537483a: function() {
            const ret = typeof self === 'undefined' ? null : self;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_WINDOW_d7f903d1508cbdc4: function() {
            const ret = typeof window === 'undefined' ? null : window;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_status_ce0a98d3c57125f3: function(arg0) {
            const ret = arg0.status;
            return ret;
        },
        __wbg_subarray_002b94d5e13d1411: function(arg0, arg1, arg2) {
            const ret = arg0.subarray(arg1 >>> 0, arg2 >>> 0);
            return ret;
        },
        __wbg_systemprover_new: function(arg0) {
            const ret = SystemProver.__wrap(arg0);
            return ret;
        },
        __wbg_then_c949d5a25a4e78f8: function(arg0, arg1, arg2) {
            const ret = arg0.then(arg1, arg2);
            return ret;
        },
        __wbg_then_e71170d78fcf8954: function(arg0, arg1) {
            const ret = arg0.then(arg1);
            return ret;
        },
        __wbg_value_f3c585ee8f5ba40c: function(arg0) {
            const ret = arg0.value;
            return ret;
        },
        __wbg_versions_276b2795b1c6a219: function(arg0) {
            const ret = arg0.versions;
            return ret;
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 820, ret: Result(Unit), inner_ret: Some(Result(Unit)) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___wasm_bindgen_cb391a3e032f37a7___JsValue__core_37ee0ce0c4cd57d5___result__Result_____wasm_bindgen_cb391a3e032f37a7___JsError___true_);
            return ret;
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
            const ret = getArrayU8FromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_generic_0000000000000003: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            const offset = table.grow(4);
            table.set(0, undefined);
            table.set(offset + 0, undefined);
            table.set(offset + 1, null);
            table.set(offset + 2, true);
            table.set(offset + 3, false);
        },
    };
    return {
        __proto__: null,
        "./siros_zkp_req_wasm_bg.js": import0,
    };
}

function wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___wasm_bindgen_cb391a3e032f37a7___JsValue__core_37ee0ce0c4cd57d5___result__Result_____wasm_bindgen_cb391a3e032f37a7___JsError___true_(arg0, arg1, arg2) {
    const ret = wasm.wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___wasm_bindgen_cb391a3e032f37a7___JsValue__core_37ee0ce0c4cd57d5___result__Result_____wasm_bindgen_cb391a3e032f37a7___JsError___true_(arg0, arg1, arg2);
    if (ret[1]) {
        throw takeFromExternrefTable0(ret[0]);
    }
}

function wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined_______true_(arg0, arg1, arg2, arg3) {
    wasm.wasm_bindgen_cb391a3e032f37a7___convert__closures_____invoke___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined___js_sys_2c0234b0fce240e5___Function_fn_wasm_bindgen_cb391a3e032f37a7___JsValue_____wasm_bindgen_cb391a3e032f37a7___sys__Undefined_______true_(arg0, arg1, arg2, arg3);
}

const JsProofJobFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_jsproofjob_free(ptr, 1));
const JsProofOutputFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_jsproofoutput_free(ptr, 1));
const SystemProverFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_systemprover_free(ptr, 1));
const ZkpPresenterFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_zkppresenter_free(ptr, 1));
const ZkpProversFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_zkpprovers_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function _assertClass(instance, klass) {
    if (!(instance instanceof klass)) {
        throw new Error(`expected instance of ${klass.name}`);
    }
}

const CLOSURE_DTORS = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(state => wasm.__wbindgen_destroy_closure(state.a, state.b));

function debugString(val) {
    // primitive types
    const type = typeof val;
    if (type == 'number' || type == 'boolean' || val == null) {
        return  `${val}`;
    }
    if (type == 'string') {
        return `"${val}"`;
    }
    if (type == 'symbol') {
        const description = val.description;
        if (description == null) {
            return 'Symbol';
        } else {
            return `Symbol(${description})`;
        }
    }
    if (type == 'function') {
        const name = val.name;
        if (typeof name == 'string' && name.length > 0) {
            return `Function(${name})`;
        } else {
            return 'Function';
        }
    }
    // objects
    if (Array.isArray(val)) {
        const length = val.length;
        let debug = '[';
        if (length > 0) {
            debug += debugString(val[0]);
        }
        for(let i = 1; i < length; i++) {
            debug += ', ' + debugString(val[i]);
        }
        debug += ']';
        return debug;
    }
    // Test for built-in
    const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
    let className;
    if (builtInMatches && builtInMatches.length > 1) {
        className = builtInMatches[1];
    } else {
        // Failed to match the standard '[object ClassName]'
        return toString.call(val);
    }
    if (className == 'Object') {
        // we're a user defined class or Object
        // JSON.stringify avoids problems with cycles, and is generally much
        // easier than looping through ownProperties of `val`.
        try {
            return 'Object(' + JSON.stringify(val) + ')';
        } catch (_) {
            return 'Object';
        }
    }
    // errors
    if (val instanceof Error) {
        return `${val.name}: ${val.message}\n${val.stack}`;
    }
    // TODO we could test for more things here, like `Set`s and `Map`s.
    return className;
}

function getArrayJsValueFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    const mem = getDataViewMemory0();
    const result = [];
    for (let i = ptr; i < ptr + 4 * len; i += 4) {
        result.push(wasm.__wbindgen_externrefs.get(mem.getUint32(i, true)));
    }
    wasm.__externref_drop_slice(ptr, len);
    return result;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function makeMutClosure(arg0, arg1, f) {
    const state = { a: arg0, b: arg1, cnt: 1 };
    const real = (...args) => {

        // First up with a closure we increment the internal reference
        // count. This ensures that the Rust closure environment won't
        // be deallocated while we're invoking it.
        state.cnt++;
        const a = state.a;
        state.a = 0;
        try {
            return f(a, state.b, ...args);
        } finally {
            state.a = a;
            real._wbg_cb_unref();
        }
    };
    real._wbg_cb_unref = () => {
        if (--state.cnt === 0) {
            wasm.__wbindgen_destroy_closure(state.a, state.b);
            state.a = 0;
            CLOSURE_DTORS.unregister(state);
        }
    };
    CLOSURE_DTORS.register(real, state, state);
    return real;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(ptr, len) {
    numBytesDecoded += len;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
        cachedTextDecoder.decode();
        numBytesDecoded = len;
    }
    return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;


    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('siros_zkp_req_wasm_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
