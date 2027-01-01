from typing import Optional

from pydantic.v1 import BaseModel


class ProwlerThreatScoreAWSModel(BaseModel):
    """
    ProwlerThreatScoreAWSModel generates a finding's output in AWS Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    AccountId: str
    Region: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Muted: bool
    Framework: str
    Name: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""


class ProwlerThreatScoreAzureModel(BaseModel):
    """
    ProwlerThreatScoreAzureModel generates a finding's output in Azure Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    SubscriptionId: str
    Location: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Muted: bool
    Framework: str
    Name: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""


class ProwlerThreatScoreGCPModel(BaseModel):
    """
    ProwlerThreatScoreGCPModel generates a finding's output in GCP Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    ProjectId: str
    Location: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Muted: bool
    Framework: str
    Name: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""


class ProwlerThreatScoreM365Model(BaseModel):
    """
    ProwlerThreatScoreM365Model generates a finding's output in M365 Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    TenantId: str
    Location: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Muted: bool
    Framework: str
    Name: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""


class ProwlerThreatScoreKubernetesModel(BaseModel):
    """
    ProwlerThreatScoreKubernetesModel generates a finding's output in Kubernetes Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    Context: str
    Cluster: str
    Namespace: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Muted: bool
    Framework: str
    Name: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""


class ProwlerThreatScoreAlibabaModel(BaseModel):
    """
    ProwlerThreatScoreAlibabaModel generates a finding's output in Alibaba Cloud Prowler ThreatScore Compliance format.
    """

    Provider: str
    Description: str
    AccountId: str
    Region: str
    AssessmentDate: str
    Requirements_Id: str
    Requirements_Description: str
    Requirements_Attributes_Title: str
    Requirements_Attributes_Section: str
    Requirements_Attributes_SubSection: Optional[str] = None
    Requirements_Attributes_AttributeDescription: str
    Requirements_Attributes_AdditionalInformation: str
    Requirements_Attributes_LevelOfRisk: int
    Requirements_Attributes_Weight: int
    Status: str
    StatusExtended: str
    ResourceId: str
    ResourceName: str
    CheckId: str
    Remediation_Recommendation_Text: str = ""
    Remediation_Recommendation_Url: str = ""
    Remediation_Code_NativeIaC: str = ""
    Remediation_Code_Terraform: str = ""
    Remediation_Code_CLI: str = ""
    Remediation_Code_Other: str = ""
