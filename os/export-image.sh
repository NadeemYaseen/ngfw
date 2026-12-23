#!/usr/bin/env bash
# Export the GencoreOS disk image as virtual machines (OS-04, ADR-0081 §7):
#
#   os/export-image.sh <gencoreos-ab.raw> <version> [output dir]
#
# Writes gencoreos-<version>.qcow2 (KVM, Proxmox) and gencoreos-<version>.ova (VMware ESXi and
# vCenter: hardware version 14, EFI, virtual IOMMU on, 4 vCPUs, 8 GB, three VMXNET3 NICs for
# management, WAN and LAN, a 64 GB thin disk on a paravirtual SCSI controller). Both disks are
# 64 GB; first boot grows the data partition to fill them. Runs qemu-img in the build container.
set -euo pipefail
img=$(realpath "${1:?usage: export-image.sh <gencoreos-ab.raw> <version> [output dir]}")
version=${2:?version}
out=$(mkdir -p "${3:-$(dirname "$img")}" && cd "${3:-$(dirname "$img")}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
disk_gb=64
name=gencoreos-$version
work=$out/export
rm -rf "$work" && mkdir -p "$work"
cp --sparse=always "$img" "$work/disk.raw"
truncate -s ${disk_gb}G "$work/disk.raw"

docker image inspect gencore-os-build >/dev/null 2>&1 || docker build -q -t gencore-os-build -f "$here/Dockerfile.build" "$here"
docker run --rm -v "$work:/w" -v "$out:/o" --entrypoint sh gencore-os-build -c "
  set -e
  qemu-img convert -c -O qcow2 /w/disk.raw /o/$name.qcow2
  qemu-img convert -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic /w/disk.raw /w/$name-disk1.vmdk"
rm -f "$work/disk.raw"

vmdk_size=$(stat -c %s "$work/$name-disk1.vmdk")
cat >"$work/$name.ovf" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!-- GencoreOS $version (ADR-0081 §7). -->
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
  xmlns:vmw="http://www.vmware.com/schema/ovf" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <References>
    <File ovf:href="$name-disk1.vmdk" ovf:id="file1" ovf:size="$vmdk_size"/>
  </References>
  <DiskSection>
    <Info>Virtual disks</Info>
    <Disk ovf:capacity="$disk_gb" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1" ovf:fileRef="file1"
      ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection>
    <Info>The appliance's networks</Info>
    <Network ovf:name="Management"><Description>Management: the web UI and SSH (first NIC)</Description></Network>
    <Network ovf:name="WAN"><Description>Internet side (second NIC, data plane)</Description></Network>
    <Network ovf:name="LAN"><Description>Inside network (third NIC, data plane)</Description></Network>
  </NetworkSection>
  <VirtualSystem ovf:id="$name">
    <Info>Gencore NGFW appliance</Info>
    <Name>Gencore NGFW</Name>
    <ProductSection>
      <Info>Product</Info>
      <Product>Gencore NGFW</Product>
      <Vendor>Gencore</Vendor>
      <Version>$version</Version>
    </ProductSection>
    <OperatingSystemSection ovf:id="96" vmw:osType="debian12_64Guest">
      <Info>GencoreOS (Debian 13)</Info>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>4 vCPUs, 8 GB, EFI, virtual IOMMU, three VMXNET3 NICs</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>$name</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-14</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits>
        <rasd:ElementName>4 virtual CPUs</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>4</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:ElementName>8192 MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>8192</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:ElementName>SCSI controller 0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>
        <rasd:ResourceType>6</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:ElementName>Hard disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
$(i=5; for n in Management WAN LAN; do cat <<NIC
      <Item>
        <rasd:AddressOnParent>$((i - 5 + 7))</rasd:AddressOnParent>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Connection>$n</rasd:Connection>
        <rasd:ElementName>Network adapter $((i - 4)) ($n)</rasd:ElementName>
        <rasd:InstanceID>$i</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
NIC
i=$((i + 1)); done)
      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>
      <vmw:Config ovf:required="false" vmw:key="flags.vvtdEnabled" vmw:value="true"/>
      <vmw:Config ovf:required="false" vmw:key="bootOptions.efiSecureBootEnabled" vmw:value="false"/>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
EOF
(
  cd "$work"
  for f in "$name.ovf" "$name-disk1.vmdk"; do
    printf 'SHA256(%s)= %s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)"
  done >"$name.mf"
  # An OVA is a tar with the descriptor first.
  tar --format=ustar -cf "$out/$name.ova" "$name.ovf" "$name.mf" "$name-disk1.vmdk"
)
rm -rf "$work"
ls -la "$out/$name.qcow2" "$out/$name.ova"
