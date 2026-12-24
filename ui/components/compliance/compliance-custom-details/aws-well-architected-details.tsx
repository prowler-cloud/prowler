import { CustomLink } from "@/components/shadcn/custom/custom-link";
import { SeverityBadge } from "@/components/shadcn/table";
import { Requirement } from "@/types/compliance";

import {
  ComplianceBadge,
  ComplianceBadgeContainer,
  ComplianceDetailContainer,
  ComplianceDetailSection,
  ComplianceDetailText,
} from "./shared-components";

export const AWSWellArchitectedCustomDetails = ({
  requirement,
}: {
  requirement: Requirement;
}) => {
  return (
    <ComplianceDetailContainer>
      {requirement.description && (
        <ComplianceDetailSection title="Description">
          <ComplianceDetailText>{requirement.description}</ComplianceDetailText>
        </ComplianceDetailSection>
      )}

      {requirement.well_architected_name && (
        <ComplianceDetailSection title="Best Practice">
          <ComplianceDetailText>
            {requirement.well_architected_name as string}
          </ComplianceDetailText>
        </ComplianceDetailSection>
      )}

      <ComplianceBadgeContainer>
        {requirement.level_of_risk && (
          <div className="flex items-center gap-2">
            <span className="text-text-neutral-tertiary text-sm font-medium">
              Risk Level:
            </span>
            <SeverityBadge
              severity={
                requirement.level_of_risk.toString().toLowerCase() as
                  | "low"
                  | "medium"
                  | "high"
              }
            />
          </div>
        )}

        {requirement.well_architected_question_id && (
          <ComplianceBadge
            label="Question ID"
            value={requirement.well_architected_question_id as string}
            variant="tag"
          />
        )}

        {requirement.well_architected_practice_id && (
          <ComplianceBadge
            label="Practice ID"
            value={requirement.well_architected_practice_id as string}
            variant="tag"
          />
        )}

        {requirement.assessment_method && (
          <ComplianceBadge
            label="Assessment"
            value={requirement.assessment_method as string}
            variant="info"
          />
        )}
      </ComplianceBadgeContainer>

      {requirement.implementation_guidance_url && (
        <ComplianceDetailSection title="Implementation Guidance">
          <CustomLink href={requirement.implementation_guidance_url as string}>
            {requirement.implementation_guidance_url as string}
          </CustomLink>
        </ComplianceDetailSection>
      )}
    </ComplianceDetailContainer>
  );
};
