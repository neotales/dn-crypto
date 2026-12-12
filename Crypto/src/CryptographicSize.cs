namespace Neotales.Crypto
{

    /// <summary>
    /// Provides checked arithmetic helpers for cryptographic buffer sizes.
    /// </summary>
    internal static class CryptographicSize
    {
        /// <summary>
        /// Adds two non-negative sizes.
        /// </summary>
        /// <param name="left">The first size.</param>
        /// <param name="right">The second size.</param>
        /// <param name="parameterName">The parameter whose value is invalid.</param>
        /// <returns>The checked sum.</returns>
        internal static int Add(int left, int right, string parameterName)
        {
            ValidateNonNegative(left, parameterName);
            ValidateNonNegative(right, parameterName);

            try
            {
                return checked(left + right);
            }
            catch (OverflowException exception)
            {
                throw new ArgumentOutOfRangeException(parameterName, exception, "The requested buffer size is too large.");
            }
        }

        /// <summary>
        /// Multiplies two non-negative sizes.
        /// </summary>
        /// <param name="left">The first size.</param>
        /// <param name="right">The second size.</param>
        /// <param name="parameterName">The parameter whose value is invalid.</param>
        /// <returns>The checked product.</returns>
        internal static int Multiply(int left, int right, string parameterName)
        {
            ValidateNonNegative(left, parameterName);
            ValidateNonNegative(right, parameterName);

            try
            {
                return checked(left * right);
            }
            catch (OverflowException exception)
            {
                throw new ArgumentOutOfRangeException(parameterName, exception, "The requested buffer size is too large.");
            }
        }

        /// <summary>
        /// Validates a non-negative size.
        /// </summary>
        /// <param name="value">The size to validate.</param>
        /// <param name="parameterName">The parameter whose value is invalid.</param>
        internal static void ValidateNonNegative(int value, string parameterName)
        {
            if (value < 0)
            {
                throw new ArgumentOutOfRangeException(parameterName, "The requested buffer size cannot be negative.");
            }
        }
    }
}
