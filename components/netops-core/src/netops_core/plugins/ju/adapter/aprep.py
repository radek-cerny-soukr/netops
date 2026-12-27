"""Junos decisions for clear selection and the preparation of one operation."""

from dataclasses import dataclass

from . import family_junos_prepare


def execute_prepare__clear_target(clear_target):
    return {"junos": clear_target}


@dataclass(frozen=True, slots=True)
class _Preparation:
    adapter: object
    clear_target: object

    def restarts(self):
        return family_junos_prepare.restarts(self.clear_target)

    def checks_clear(self):
        return family_junos_prepare.checks_clear(self.adapter, self.clear_target)

    def restart_plan(self, access, device, request, before_text, spec, *, build_clear_plan):
        return family_junos_prepare.restart_plan(
            access, device, request, self.clear_target, before_text, spec, build_clear_plan=build_clear_plan)

    def batch_options(self, before_text):
        return family_junos_prepare.batch_options(self.adapter, before_text)

    def bind_authorization(self, device, access, plan, request, before_text, undo_plan, *, applying, secret_tag_key,
                           plan_digest):
        if family_junos_prepare.binds_authorization(device, request):
            family_junos_prepare.bind_authorization(access, secret_tag_key(), plan, request, before_text,
                                                   undo_plan, applying=applying, plan_digest=plan_digest)


def execute_prepare__prepared(adapter, clear_target):
    return _Preparation(adapter, clear_target)
