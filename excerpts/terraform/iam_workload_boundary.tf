# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not a standalone Terraform root. All rights reserved.
#
# Highlights:
# 1. Confused-deputy conditions (aws:SourceAccount + aws:SourceArn) on ECS task trust.
# 2. IAM Permissions Boundary denying IAM user/key creation and managed admin policies.
# 3. Least-privilege ECS task role: exact DynamoDB item ops (no Scan/Batch*),
#    KMS gated by kms:ViaService = dynamodb.<region>.amazonaws.com, and single-pool
#    Cognito AdminCreateUser.
# 4. Dedicated KMS customer-managed key (CMK) policy with automatic rotation and
#    service-scoped kms:CallerAccount + kms:ViaService conditions.

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    sid    = "EcsTasksAssume"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:ecs:${local.region}:${local.account_id}:*"]
    }
  }
}

data "aws_iam_policy_document" "workload_boundary" {
  statement {
    sid    = "DenyUserCredentials"
    effect = "Deny"
    actions = [
      "iam:CreateUser",
      "iam:CreateAccessKey",
      "iam:CreateLoginProfile",
      "iam:AttachUserPolicy",
      "iam:PutUserPolicy",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyAttachAdminPolicies"
    effect = "Deny"
    actions = [
      "iam:AttachRolePolicy",
      "iam:AttachUserPolicy",
      "iam:AttachGroupPolicy",
    ]
    resources = ["*"]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values = [
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws:iam::aws:policy/IAMFullAccess",
        "arn:aws:iam::aws:policy/PowerUserAccess",
      ]
    }
  }

  statement {
    sid = "ApplicationTableOnly"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
      "dynamodb:DeleteItem",
      "dynamodb:Query",
    ]
    resources = concat([var.table_arn], local.table_index_arns)
  }

  statement {
    sid       = "CreateUserInOnePool"
    actions   = ["cognito-idp:AdminCreateUser"]
    resources = [var.cognito_user_pool_arn]
  }

  statement {
    sid = "AppKeyForTask"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
    ]
    resources = [var.data_kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "task" {
  name                 = "${var.name_prefix}-ecs-task"
  description          = "Application role. Table, app CMK, one metric namespace, and AdminCreateUser on one pool."
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
  permissions_boundary = aws_iam_policy.workload_boundary.arn

  tags = var.tags
}

data "aws_iam_policy_document" "data_key" {
  source_policy_documents = [data.aws_iam_policy_document.kms_root.json]

  statement {
    sid = "DynamoDBServiceUse"
    principals {
      type        = "Service"
      identifiers = ["dynamodb.amazonaws.com"]
    }
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:CreateGrant",
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "data" {
  description             = "MailSentinel application and DynamoDB data key."
  deletion_window_in_days = var.kms_deletion_window_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.data_key.json

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-data"
  })
}
