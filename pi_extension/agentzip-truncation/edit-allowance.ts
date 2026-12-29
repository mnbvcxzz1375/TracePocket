/** A host may attach a short factual reminder to the last tool results of
 * one bounded editing turn. No access to task text, source or test labels. */
export interface EditAllowance {
    readonly setup: number;
    readonly sourceBytesLeft: number;
    readonly proposalsLeft: number;
    readonly accepted: boolean;
}

/** Construct anew for each turn and invalidate on a session or branch change.
 * The last permitted request is reserved by the host for a text response. */
export function createEditBudgetNotice(requestLimit: number) {
    if (!Number.isSafeInteger(requestLimit) || requestLimit < 2) throw new RangeError("Invalid setup limit");
    let last = 0;
    let closed = false;
    return ({setup, sourceBytesLeft, proposalsLeft, accepted}: EditAllowance) => {
        if (closed) return;
        if (accepted === true) { closed = true; return; }
        if (accepted !== false || ![setup, sourceBytesLeft, proposalsLeft].every(Number.isSafeInteger)
            || setup <= last || setup > requestLimit || sourceBytesLeft < 0 || proposalsLeft < 0) return;
        last = setup;
        if (!proposalsLeft) { closed = true; return; }
        const left = requestLimit - setup - 1;
        if (left !== 1 && left !== 2) return;
        return `\n[Host budget. At most ${left} further tool-using step${left === 2 ? "s" : ""} before the final text response. `
            + `${sourceBytesLeft} source bytes and ${proposalsLeft} proposal attempts left. `
            + "Submit a change only if the inspected evidence supports it. Otherwise state the blocker.]";
    };
}
