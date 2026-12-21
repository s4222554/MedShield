const wardBanner = document.getElementById("dept-banner");

if (wardBanner && window.location.hash.length > 1) {
  const requestedWard = decodeURIComponent(window.location.hash.slice(1));
  const mode = document.body.dataset.mode;

  if (mode === "vulnerable") {
    wardBanner.innerHTML = "Active Hospital Ward: " + requestedWard;
  } else {
    const allowedWards = ["Cardiology", "Radiology", "Emergency", "Laboratory"];
    let safeWard = "Cardiology";

    if (allowedWards.includes(requestedWard)) {
      safeWard = requestedWard;
    }

    wardBanner.textContent = "Active Hospital Ward: " + safeWard;
  }
}
