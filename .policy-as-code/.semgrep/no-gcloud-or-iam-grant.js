// Fixture for no-gcloud-or-iam-grant.yaml: the JavaScript half (agency-orchestrator#80). src/ holds
// plain JavaScript too (src/session-gate/gate.js), and the rule reads it the same way.

// ruleid: dy-no-gcloud-or-iam-grant-in-service-code
const cleanupHint = `gcloud compute instances delete ${instanceName} --zone ${zone}`;

async function grantOnProject(project, policy) {
  // ruleid: dy-no-gcloud-or-iam-grant-in-service-code
  const url = `https://cloudresourcemanager.googleapis.com/v1/projects/${project}:setIamPolicy`;
  return fetch(url, { method: "POST", body: JSON.stringify({ policy }) });
}

// ok: dy-no-gcloud-or-iam-grant-in-service-code
const permissionHint = "compute.instances.create (e.g. roles/compute.instanceAdmin.v1)";

async function readPolicy(project) {
  // ok: dy-no-gcloud-or-iam-grant-in-service-code
  return fetch(`https://cloudresourcemanager.googleapis.com/v1/projects/${project}:getIamPolicy`, { method: "POST" });
}
