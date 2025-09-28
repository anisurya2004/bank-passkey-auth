/**
 * Simple risk engine for transaction assessment
 * Returns 'LOW' or 'HIGH' based on heuristics
 */

const calculateRisk = ({ amount, payee, userId }) => {
  // High value threshold
  if (amount > 50000) {
    return 'HIGH';
  }

  // Suspicious payee patterns (basic check)
  const suspiciousPatterns = ['unknown', 'cash', 'urgent', 'immediate'];
  const payeeLower = payee.toLowerCase();

  if (suspiciousPatterns.some(pattern => payeeLower.includes(pattern))) {
    return 'HIGH';
  }

  // Time-based risk (odd hours - late night/early morning)
  const currentHour = new Date().getHours();
  if (currentHour < 6 || currentHour > 22) {
    return 'HIGH';
  }

  // Default to LOW risk
  return 'LOW';
};

module.exports = {
  calculateRisk
};
