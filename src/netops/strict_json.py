"""JSON objects without duplicate keys."""


def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object keys are unsupported")
        result[key] = value
    return result
