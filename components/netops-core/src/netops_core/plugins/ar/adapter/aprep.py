"""EOS decisions for one preparation, evaluated in the order chosen by the Admin."""

from dataclasses import dataclass

from . import family_eos_prepare


@dataclass(frozen=True, slots=True)
class _Preparation:
    adapter: object
    individual: bool

    def leftover_codes(self):
        return family_eos_prepare.leftover_codes(self.adapter)

    def clears_runtime(self):
        return family_eos_prepare.clears_runtime(self.adapter)

    def owns(self):
        return family_eos_prepare.owns(self.adapter)

    def read_save_diff(self, access, device, before_text):
        return family_eos_prepare.read_save_diff(self.adapter, access, device, before_text)

    def individual_plan(self, runtime, access, device, request, before_text, *, baseline_document, inventory):
        baseline = baseline_document(device.name) if family_eos_prepare.needs_baseline(request) else None
        return family_eos_prepare.individual_plan(
            runtime, access, device, request, before_text, baseline, inventory=inventory)


def execute_prepare__prepared(adapter, device, request, transaction):
    return _Preparation(adapter, family_eos_prepare.is_individual(device, request, transaction))
