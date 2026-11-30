terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

#Dynmaically queries for Rocky Linux 9 AMI
data "aws_ami" "rocky9" {
  most_recent = true
  owners      = ["792107900819"] # Official Rocky Enterpise AMI

  filter {
    name   = "name"
    values = ["Rocky-9-EC2-Base-9.*x86_64*"]
  }
}

resource "aws_security_group" "ssh_only" {
  name        = "allowed_ssh"
  description = "Allow SSH inbound traffic"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_ip_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "lab_server" {
  ami                    = data.aws_ami.rocky9.id
  instance_type          = var.instance_type
  key_name               = var.key_name
  vpc_security_group_ids = [aws_security_group.ssh_only.name]

  tags = {
    Name        = "IaC-Security-Lab-Node"
    Environment = "Lab"
  }
}