variable "aws_region" {
  description = "AWS region for the SOC lab"
  type        = string
  default     = "us-east-1"
}

variable "allowed_ips" {
  description = "Allowed administrative source IPs (Work and Home)"
  type        = list(string)
}

variable "key_name" {
  description = "Existing AWS EC2 key pair name"
  type        = string
  default     = "soc-lab-key"
}

variable "wazuh_instance_type" {
  type    = string
  default = "t3.large"
}

variable "windows_instance_type" {
  type    = string
  default = "t3.medium"
}

variable "linux_instance_type" {
  type    = string
  default = "t3.small"
}
