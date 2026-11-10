function isValidTransactionReference(reference) {
  return typeof reference === 'string' &&
    /^session_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_\d+$/i.test(reference);
}

function buildTransactionReferenceWhere(reference, session) {
  return {
    checkoutSessionId: session,
    ...(isValidTransactionReference(reference)
      ? { transactionReference: reference }
      : { orderReferences: { has: reference } }),
  };
}

module.exports = { isValidTransactionReference, buildTransactionReferenceWhere };
