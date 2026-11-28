// s21c1 fixture (bug-bounty research): Railway Infrastructure-as-Code file
import { defineRailway, project, service } from "railway/iac";

export default defineRailway(() => {
  const svc = service("s21c1-svc");
  return project("s9roles-hold", { resources: [svc] });
});
