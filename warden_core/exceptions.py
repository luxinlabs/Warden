class WardenError(Exception):
    pass


class NoVerifiedToolFound(WardenError):
    pass


class TaintedMemoryWriteBlocked(WardenError):
    pass


class ToolVerificationRejected(WardenError):
    pass


class InvocationBlocked(WardenError):
    pass


class ViralLoopDetected(WardenError):
    pass
