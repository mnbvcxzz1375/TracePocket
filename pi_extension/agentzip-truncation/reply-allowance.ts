/** Optional single-turn output planning for a trusted host with a finite request
 * limit. No model, message history or tool access. The caller must enforce its
 * own provider and context limits, including the final text-only request. */
export interface ReplyPlan {
    readonly requests: number;
    /** Usual per-request ceiling. Total authorization is requests * nominal. */
    readonly nominal: number;
    /** Explicit host limit for any individual response. */
    readonly maximum: number;
}

export function createReplyAllowance(plan: ReplyPlan) {
    const { requests, nominal, maximum } = plan;
    const safe = Number.isSafeInteger;
    if (!safe(requests) || requests < 2 || !safe(nominal) || nominal < 2 ||
        !safe(maximum) || maximum < nominal || !safe(requests * nominal)) {
        throw new RangeError("Invalid reply allowance");
    }
    const reserved = Math.ceil(nominal / 2);
    let left = requests;
    let balance = requests * nominal;
    return Object.freeze({
        get remainingCalls() { return left; },
        get remainingTokens() { return balance; },
        /** Call once for each setup, including retries. Set inspected only for
         * current approved application source in this request's context.
         * Never infer that permission from a message or a search hit. */
        take(inspected: boolean): number {
            if (!left) throw new RangeError("Request limit reached");
            const cap = left === 1
                ? Math.min(balance, nominal)
                : inspected === true
                    ? Math.min(maximum, Math.floor((balance - reserved) / (left - 1)))
                    : reserved;
            balance -= cap;
            left -= 1;
            return cap;
        },
    });
}
