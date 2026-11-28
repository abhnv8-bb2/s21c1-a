// s21c1 fixture (bug-bounty research): Railway Infrastructure-as-Code file
import { defineRailway, project } from "railway/iac";

// PR: remove s21c1-svc from the project
export default defineRailway(() => project("s9roles-hold", { resources: [] }));
// re-plan
