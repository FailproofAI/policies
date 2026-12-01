/**
 * The pack's entry: registers every policy with the failproofai that loads it.
 * `failproofai` is external to the bundle; the CLI resolves it at load time.
 */
import { customPolicies } from "failproofai";
import { POLICIES } from "./policies";

for (const policy of POLICIES) {
  customPolicies.add({
    name: policy.name,
    description: policy.description,
    category: policy.category,
    defaultEnabled: policy.defaultEnabled === true,
    match: policy.match,
    fn: policy.fn,
    ...(policy.params !== undefined ? { params: policy.params } : {}),
    ...(policy.authority !== undefined ? { authority: policy.authority } : {}),
    ...(policy.reviewedBy !== undefined ? { reviewedBy: policy.reviewedBy } : {}),
  });
}
